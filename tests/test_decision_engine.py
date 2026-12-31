"""Tactical decisions select observed work without inventing coverage or proof."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from swarm_harness.contracts import EngagementPolicy
from swarm_harness.decision_engine import (
    DecisionLimits, DecisionState, EvidenceOpportunity, EvidenceTier,
    OpportunityKind, TacticalDecisionEngine,
)


BASE = "http://127.0.0.1:41234"


def policy(*, max_requests: int = 20) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="local-decision", allowed_origins=(BASE,),
        allowed_personas=("owner", "peer"), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=max_requests,
    )


def opportunity(
    ident: str, *, kind: OpportunityKind = OpportunityKind.CROSS_PERSONA_READ,
    tier: EvidenceTier = EvidenceTier.OBSERVED, impact: int = 4,
    reachability: int = 4, information_gain: int = 4, cost: int = 4,
) -> EvidenceOpportunity:
    return EvidenceOpportunity(
        ident, kind, BASE + "/resources/" + ident, "peer", tier,
        ("a" * 64,), impact, reachability, information_gain,
        cost, 1, ("mapping-ticket",), ("account:peer",),
    )


def test_observed_opportunities_are_ranked_with_explicit_capacity() -> None:
    engine = TacticalDecisionEngine(
        policy(), supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
        limits=DecisionLimits(max_new_tickets=2, request_capacity=7),
    )
    high = opportunity("high", impact=5, cost=4)
    cheap = opportunity("cheap", impact=4, cost=3)
    excess = opportunity("excess", impact=3, cost=3)
    inferred = opportunity("inferred", tier=EvidenceTier.INFERRED, impact=5)
    unknown = opportunity("unknown", kind=OpportunityKind.INPUT_BOUNDARY)
    attempted = opportunity("attempted", impact=5)
    out_of_scope = replace(opportunity("external"), target_url="http://outside.test/foreign")
    no_effect = opportunity("no-effect", impact=0)
    items = (cheap, inferred, unknown, high, excess, attempted, out_of_scope, no_effect)
    batch = engine.decide(items, attempted_ids=frozenset({"attempted"}))
    assert tuple(item.opportunity_id for item in batch.selected) == ("high", "cheap")
    assert batch.selected_count == 2
    assert batch.request_capacity_reserved == 7
    assert batch.observed_denominator == 7 and batch.inferred_count == 1
    states = {item.opportunity.opportunity_id: item.state for item in batch.decisions}
    assert states["inferred"] is DecisionState.INFERRED_ONLY
    assert states["unknown"] is DecisionState.UNSUPPORTED
    assert states["attempted"] is DecisionState.ALREADY_ATTEMPTED
    assert states["external"] is DecisionState.OUT_OF_SCOPE
    assert states["no-effect"] is DecisionState.NO_PROTECTED_EFFECT
    assert states["excess"] in {DecisionState.FANOUT, DecisionState.BUDGET}
    assert engine.decide(reversed(items), attempted_ids=frozenset({"attempted"})) == batch


def test_engagement_request_cap_and_unsupported_action_are_enforced() -> None:
    engine = TacticalDecisionEngine(
        policy(max_requests=3), supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
        limits=DecisionLimits(max_new_tickets=4, request_capacity=100),
    )
    batch = engine.decide((opportunity("first", cost=2), opportunity("second", cost=2)))
    assert batch.selected_count == 1 and batch.request_capacity_reserved == 2
    assert {item.state for item in batch.decisions} == {DecisionState.SELECTED, DecisionState.BUDGET}

    no_read = replace(policy(), allowed_actions=("reason",))
    blocked = TacticalDecisionEngine(
        no_read, supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
    ).decide((opportunity("first"),))
    assert blocked.decisions[0].state is DecisionState.OUT_OF_SCOPE

    no_authentication = replace(policy(), allowed_actions=("read",))
    blocked = TacticalDecisionEngine(
        no_authentication, supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
    ).decide((opportunity("first"),))
    assert blocked.decisions[0].state is DecisionState.OUT_OF_SCOPE
    input_boundary = opportunity("input", kind=OpportunityKind.INPUT_BOUNDARY)
    blocked_input = TacticalDecisionEngine(
        no_authentication, supported_kinds=(OpportunityKind.INPUT_BOUNDARY,),
    ).decide((input_boundary,))
    assert blocked_input.decisions[0].state is DecisionState.OUT_OF_SCOPE


def test_approval_decision_requires_authorized_mutation_and_actions() -> None:
    approval = opportunity("approval", kind=OpportunityKind.WORKFLOW_GATE)
    for candidate_policy in (
        replace(policy(), allowed_actions=("authenticate", "read", "approve")),
        replace(policy(), allowed_actions=("authenticate", "read"), allow_mutations=True),
    ):
        batch = TacticalDecisionEngine(
            candidate_policy, supported_kinds=(OpportunityKind.WORKFLOW_GATE,),
        ).decide((approval,))
        assert batch.decisions[0].state is DecisionState.OUT_OF_SCOPE
    allowed = replace(
        policy(), allowed_actions=("authenticate", "read", "approve"),
        allow_mutations=True,
    )
    assert TacticalDecisionEngine(
        allowed, supported_kinds=(OpportunityKind.WORKFLOW_GATE,),
    ).decide((approval,)).selected == (approval,)


def test_invalid_or_duplicate_opportunities_never_enter_a_decision_batch() -> None:
    with pytest.raises(ValueError, match="artifact"):
        replace(opportunity("bad"), source_artifact_ids=("not-a-digest",))
    with pytest.raises(ValueError, match="decision factors"):
        replace(opportunity("bad"), potential_impact=9)
    engine = TacticalDecisionEngine(policy(), supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,))
    with pytest.raises(ValueError, match="distinct"):
        engine.decide((opportunity("same"), opportunity("same")))


def test_inferred_js_route_may_only_get_a_bounded_validation_ticket() -> None:
    inferred = opportunity("script-literal", kind=OpportunityKind.ROUTE_VALIDATION,
                           tier=EvidenceTier.INFERRED, impact=1, cost=6)
    selected = TacticalDecisionEngine(
        policy(), supported_kinds=(OpportunityKind.ROUTE_VALIDATION,),
        limits=DecisionLimits(max_new_tickets=1, request_capacity=6),
    ).decide((inferred,))
    assert selected.selected == (inferred,)
    assert selected.inferred_count == 1 and selected.observed_denominator == 0
    no_capacity = TacticalDecisionEngine(
        policy(), supported_kinds=(OpportunityKind.ROUTE_VALIDATION,),
        limits=DecisionLimits(max_new_tickets=1, request_capacity=0),
    ).decide((inferred,))
    assert no_capacity.decisions[0].state is DecisionState.BUDGET
    ordinary = replace(inferred, kind=OpportunityKind.CROSS_PERSONA_READ)
    assert TacticalDecisionEngine(
        policy(), supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
    ).decide((ordinary,)).decisions[0].state is DecisionState.INFERRED_ONLY
    expired = replace(policy(), ends_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert TacticalDecisionEngine(
        expired, supported_kinds=(OpportunityKind.ROUTE_VALIDATION,),
    ).decide((inferred,)).decisions[0].state is DecisionState.OUT_OF_SCOPE


def test_large_bounded_slice_preserves_auditable_selection_and_denominators() -> None:
    engine = TacticalDecisionEngine(
        policy(max_requests=100),
        supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
        limits=DecisionLimits(max_new_tickets=8, request_capacity=40),
    )
    opportunities = tuple(
        opportunity(f"record-{index:03d}",
                    tier=(EvidenceTier.INFERRED if index % 4 == 0
                          else EvidenceTier.OBSERVED))
        for index in range(512)
    )
    batch = engine.decide(opportunities)
    assert len(batch.decisions) == 512
    assert batch.selected_count == 8
    assert batch.observed_denominator == 384
    assert batch.inferred_count == 128
    assert batch.request_capacity_reserved == 32
    assert len({item.opportunity_id for item in batch.selected}) == 8
