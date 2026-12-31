"""Synthetic proposal selection never grants model-authored execution scope."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import hashlib

import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease, safe_failure_category
from swarm_harness.model_adapter import (
    DuplicateModelCall, ModelCallResult, ModelCallUncertain,
    ModelOutputRejected, ModelSuggestion, ModelUsage,
)
from swarm_harness.model_wallet import WalletDenied
from swarm_harness.policy import PolicyBlocked
from swarm_harness.proposal_admission import (
    DEFER_PROPOSAL, PlanningSummary, ProposalBroker, ProposalRejected,
    ProposalTemplate,
)
from swarm_harness.storage import StoredTicket


@pytest.fixture
def context():
    policy = EngagementPolicy(
        engagement_id="synthetic-engagement",
        allowed_origins=("http://127.0.0.1:41234",),
        allowed_personas=("owner", "other"),
        allowed_actions=("reason", "read"),
        max_requests=10,
    )
    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url="http://127.0.0.1:41234/observed",
        persona="owner",
        hypothesis="Consider a bounded synthetic observation",
        permitted_tools=("routerhub_chat",),
        permitted_actions=("reason",),
        expected_evidence=("synthetic summary",),
        success_criterion="One label or defer",
        stop_criterion="Any evidence or policy disagreement",
        request_budget=1,
        ticket_id="planner-ticket",
    )
    lease = Lease(StoredTicket.from_mission(
        mission, max_cost_usd=Decimal("0.001"),
    ), "planner-lease-a", "planner", 1, 1000, None)
    summary = PlanningSummary(
        "A controlled owner object and a distinct authorized persona were observed in a local fixture.",
        ("b" * 64, "c" * 64),
        ("cross_persona_read", DEFER_PROPOSAL),
    )
    digest = hashlib.sha256(summary.artifact_bytes()).hexdigest()
    return policy, lease, summary, digest


class FakeProvider:
    def __init__(self, *, action: str = "cross_persona_read", evidence_ids=None,
                 fail=False, cost=Decimal("0.00001000"), model_id="local-mock"):
        self.action = action
        self.evidence_ids = evidence_ids
        self.fail = fail
        self.cost = cost
        self.model_id = model_id
        self.calls: list[str] = []

    def suggest(self, lease, call, *, reservation_key=None):
        assert lease.ticket.id == "planner-ticket"
        assert call.data_class == "synthetic"
        assert len(call.evidence_ids) == 1
        assert reservation_key is not None
        if reservation_key in self.calls:
            raise DuplicateModelCall("same durable reservation key")
        self.calls.append(reservation_key)
        if self.fail:
            raise TimeoutError("synthetic provider unavailable")
        return ModelCallResult(
            ModelSuggestion(
                "A bounded next step is possible.", self.action,
                self.evidence_ids if self.evidence_ids is not None else call.evidence_ids,
            ),
            ModelUsage(60, 0, 15), self.cost,
            reservation_key, self.model_id, "mock-1",
        )


def make_broker(policy, lease, summary, digest, provider, *, builder=None, reader=None,
                source_check=None):
    def valid_reader(provided_lease, provided_digest):
        if provided_lease.lease_id != lease.lease_id or provided_digest != digest:
            raise ProposalRejected("artifact was not produced by current planner lease")
        return summary.artifact_bytes()

    def valid_builder(planner_lease, _summary):
        mission = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url="http://127.0.0.1:41234/owned-object",
            persona="other",
            hypothesis="Test access to the observed owner object",
            permitted_tools=("http_executor",),
            permitted_actions=("read",),
            expected_evidence=("raw_http", "controls"),
            success_criterion="Authoritative read-back and controls",
            stop_criterion="Any control disagreement",
            request_budget=3,
            request_allowlist=(("GET", "http://127.0.0.1:41234/owned-object"),),
            prerequisites=(planner_lease.ticket.id,),
            ticket_id="bounded-child",
        )
        return StoredTicket.from_mission(mission)

    def valid_source_check(provided_lease, source_ids):
        if provided_lease.ticket.id != lease.ticket.id or source_ids != summary.source_evidence_ids:
            raise ProposalRejected("source artifact is not a completed prerequisite")

    return ProposalBroker(
        provider, policy, reader or valid_reader, source_check or valid_source_check,
        {"cross_persona_read": ProposalTemplate(
            builder or valid_builder,
            allowed_tools=("http_executor",), allowed_actions=("read",),
            max_request_budget=3,
        )},
    )


def test_synthetic_selection_yields_bounded_child_with_stable_reservation(context):
    policy, lease, summary, digest = context
    provider = FakeProvider()
    broker = make_broker(policy, lease, summary, digest, provider)
    proposal = broker.plan(lease, summary, digest)
    assert proposal.child_ticket is not None
    assert proposal.child_ticket.mission.persona == "other"
    assert proposal.child_ticket.mission.request_allowlist == (
        ("GET", "http://127.0.0.1:41234/owned-object"),
    )
    assert proposal.evidence_ids == (digest,)
    assert proposal.proposed_action == "cross_persona_read"
    assert proposal.reservation_key == broker.reservation_key("planner-ticket", digest)
    audit = proposal.audit_bytes(digest, summary.source_evidence_ids)
    assert b"synthetic-model-decision-v1" in audit
    assert b"bounded-child" in audit
    assert b"owned-object" not in audit
    assert b"A bounded next step is possible" not in audit
    later_lease = replace(lease, lease_id="planner-lease-retry", attempt=2)
    assert broker.reservation_key(later_lease.ticket.id, digest) == proposal.reservation_key
    with pytest.raises(DuplicateModelCall):
        broker.plan(lease, summary, digest)
    assert len(provider.calls) == 1


def test_defer_is_an_explicit_no_child_result(context):
    policy, lease, summary, digest = context
    broker = make_broker(policy, lease, summary, digest, FakeProvider(action=DEFER_PROPOSAL))
    proposal = broker.plan(lease, summary, digest)
    assert proposal.child_ticket is None
    assert proposal.proposed_action == DEFER_PROPOSAL
    assert proposal.evidence_ids == (digest,)
    assert b'"state":"DEFERRED"' in proposal.audit_bytes(
        digest, summary.source_evidence_ids,
    )


@pytest.mark.parametrize("provider", [
    FakeProvider(cost=Decimal("0.002")),
    FakeProvider(model_id="unsafe\nmodel"),
])
def test_provider_cannot_forge_cost_or_audit_identity(context, provider):
    policy, lease, summary, digest = context
    broker = make_broker(policy, lease, summary, digest, provider)
    with pytest.raises(ProposalRejected, match="provider result"):
        broker.plan(lease, summary, digest)


@pytest.mark.parametrize("action,refs", [
    ("unregistered_tool", None),
    ("cross_persona_read", ("f" * 64,)),
])
def test_forged_provider_result_is_rejected(context, action, refs):
    policy, lease, summary, digest = context
    provider = FakeProvider(action=action, evidence_ids=refs)
    broker = make_broker(policy, lease, summary, digest, provider)
    with pytest.raises(ProposalRejected, match="provider result"):
        broker.plan(lease, summary, digest)


def test_forged_or_changed_planner_artifact_never_reaches_provider(context):
    policy, lease, summary, digest = context
    provider = FakeProvider()
    wrong_lease_reader = lambda _lease, _digest: (_ for _ in ()).throw(
        ProposalRejected("artifact was not produced by current planner lease")
    )
    broker = make_broker(policy, lease, summary, digest, provider, reader=wrong_lease_reader)
    with pytest.raises(ProposalRejected, match="current planner lease"):
        broker.plan(lease, summary, digest)
    changed = make_broker(policy, lease, summary, digest, provider,
                          reader=lambda _lease, _digest: summary.artifact_bytes() + b" ")
    with pytest.raises(ProposalRejected, match="artifact bytes disagree"):
        changed.plan(lease, summary, digest)
    assert provider.calls == []


def test_forged_source_reference_never_reaches_provider(context):
    policy, lease, summary, digest = context
    provider = FakeProvider()
    def reject_source(_lease, _ids):
        raise ProposalRejected("source artifact is not a completed prerequisite")
    broker = make_broker(policy, lease, summary, digest, provider,
                         source_check=reject_source)
    with pytest.raises(ProposalRejected, match="completed prerequisite"):
        broker.plan(lease, summary, digest)
    assert provider.calls == []


def test_template_cannot_expand_scope_or_omit_causal_dependency(context):
    policy, lease, summary, digest = context
    base = make_broker(policy, lease, summary, digest, FakeProvider())
    safe = base.templates["cross_persona_read"].build(lease, summary)
    assert safe.mission.prerequisites == ("planner-ticket",)

    def out_of_scope(_lease, _summary):
        child = replace(
            safe.mission,
            target_url="https://outside.example/owned-object",
            request_allowlist=(("GET", "https://outside.example/owned-object"),),
        )
        return StoredTicket.from_mission(child)

    broker = make_broker(policy, lease, summary, digest, FakeProvider(), builder=out_of_scope)
    with pytest.raises(PolicyBlocked, match="outside engagement"):
        broker.plan(lease, summary, digest)

    def unlinked(_lease, _summary):
        return StoredTicket.from_mission(replace(safe.mission, prerequisites=()))

    broker = make_broker(policy, lease, summary, digest, FakeProvider(), builder=unlinked)
    with pytest.raises(ProposalRejected, match="template exceeded"):
        broker.plan(lease, summary, digest)


def test_provider_failure_never_builds_child(context):
    policy, lease, summary, digest = context
    built = []
    provider = FakeProvider(fail=True)
    broker = make_broker(policy, lease, summary, digest, provider,
                         builder=lambda *_: built.append("called"))
    with pytest.raises(TimeoutError):
        broker.plan(lease, summary, digest)
    assert built == []


def test_bad_source_references_and_unregistered_labels_fail_before_call(context):
    policy, lease, summary, digest = context
    with pytest.raises(ValueError, match="source artifact IDs"):
        PlanningSummary(summary.task_summary, ("not-a-digest",), summary.permitted_proposals)
    altered = replace(summary, permitted_proposals=("unregistered",))
    provider = FakeProvider()
    broker = make_broker(policy, lease, summary, digest, provider)
    with pytest.raises(ProposalRejected, match="unregistered"):
        broker.plan(lease, altered, digest)
    assert provider.calls == []


def test_model_planner_lease_cannot_also_hold_http_or_mutation_capability(context):
    policy, lease, summary, digest = context
    provider = FakeProvider()
    mixed = replace(
        lease,
        ticket=StoredTicket.from_mission(replace(
            lease.ticket.mission,
            permitted_tools=("routerhub_chat", "http_executor"),
            permitted_actions=("reason", "read"),
        )),
    )
    broker = make_broker(policy, lease, summary, digest, provider)
    with pytest.raises(ProposalRejected, match="isolated model-only"):
        broker.plan(mixed, summary, digest)
    assert provider.calls == []


def test_model_failures_keep_fixed_redacted_categories():
    assert safe_failure_category(ModelOutputRejected("raw provider text")) == "ModelOutputRejected"
    assert safe_failure_category(ModelCallUncertain("key", "secret")) == "ModelCallUncertain"
    assert safe_failure_category(WalletDenied("private ledger path")) == "WalletDenied"
    assert safe_failure_category(DuplicateModelCall("private key")) == "DuplicateModelCall"
    assert safe_failure_category(ProposalRejected("private target URL")) == "ProposalRejected"
