"""Deterministic, explainable selection of evidence-backed active work.

This module chooses which observed opportunities deserve bounded tickets.
The ROUTE_VALIDATION handler is the sole exception: an inferred JS literal
may receive an exact GET validation ticket, without finding/coverage credit.
It does not infer a vulnerability from a route, response status, or model text;
any eventual protected-effect claim still needs an independent verifier.
The caller still has to check source-artifact provenance in PostgreSQL and
admit every selected mission through the policy authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import re
from typing import Iterable

from .contracts import EngagementPolicy
from .policy import PolicyBlocked, PolicyEnforcer


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class EvidenceTier(StrEnum):
    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"


class OpportunityKind(StrEnum):
    ROUTE_VALIDATION = "ROUTE_VALIDATION"
    CROSS_PERSONA_READ = "CROSS_PERSONA_READ"
    WORKFLOW_GATE = "WORKFLOW_GATE"
    INPUT_BOUNDARY = "INPUT_BOUNDARY"
    CLIENT_SCRIPT = "CLIENT_SCRIPT"
    FILE_HANDLING = "FILE_HANDLING"
    PROTOCOL = "PROTOCOL"
    RACE_STATE = "RACE_STATE"


class DecisionState(StrEnum):
    SELECTED = "SELECTED"
    INFERRED_ONLY = "INFERRED_ONLY"
    NO_PROTECTED_EFFECT = "NO_PROTECTED_EFFECT"
    UNSUPPORTED = "UNSUPPORTED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    ALREADY_ATTEMPTED = "ALREADY_ATTEMPTED"
    BUDGET = "BUDGET"
    FANOUT = "FANOUT"


@dataclass(frozen=True, slots=True)
class EvidenceOpportunity:
    """A controller projection, never a worker finding.

    `potential_impact` and `information_gain` prioritize work; they make no
    severity claim. The actual request set is built later by a registered
    technique handler. `source_artifact_ids` must be checked against durable
    producer leases before a child ticket is committed.
    """

    opportunity_id: str
    kind: OpportunityKind
    target_url: str
    persona: str
    evidence_tier: EvidenceTier
    source_artifact_ids: tuple[str, ...]
    potential_impact: int
    reachability: int
    information_gain: int
    estimated_requests: int
    operational_risk: int
    prerequisite_ids: tuple[str, ...] = ()
    resource_locks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.opportunity_id or len(self.opportunity_id) > 160 or not self.persona:
            raise ValueError("opportunity requires bounded identity and persona")
        if not isinstance(self.kind, OpportunityKind) or not isinstance(self.evidence_tier, EvidenceTier):
            raise ValueError("opportunity kind and evidence tier must be typed")
        if (not self.source_artifact_ids or len(self.source_artifact_ids) > 16
                or len(set(self.source_artifact_ids)) != len(self.source_artifact_ids)
                or any(_SHA256.fullmatch(ref) is None for ref in self.source_artifact_ids)):
            raise ValueError("opportunity needs bounded, unique artifact references")
        if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 5
               for value in (self.potential_impact, self.reachability,
                             self.information_gain, self.operational_risk)):
            raise ValueError("decision factors must be integers from zero to five")
        if (not isinstance(self.estimated_requests, int) or isinstance(self.estimated_requests, bool)
                or self.estimated_requests < 1):
            raise ValueError("positive request estimate required")
        if len(set(self.prerequisite_ids)) != len(self.prerequisite_ids):
            raise ValueError("duplicate prerequisites are not permitted")
        if len(set(self.resource_locks)) != len(self.resource_locks):
            raise ValueError("duplicate locks are not permitted")


@dataclass(frozen=True, slots=True)
class WorkDecision:
    opportunity: EvidenceOpportunity
    state: DecisionState
    reason: str


@dataclass(frozen=True, slots=True)
class DecisionBatch:
    decisions: tuple[WorkDecision, ...]
    selected_count: int
    observed_denominator: int
    inferred_count: int
    request_capacity_reserved: int

    @property
    def selected(self) -> tuple[EvidenceOpportunity, ...]:
        return tuple(item.opportunity for item in self.decisions
                     if item.state is DecisionState.SELECTED)


@dataclass(frozen=True, slots=True)
class DecisionLimits:
    max_new_tickets: int = 4
    request_capacity: int = 40
    max_operational_risk: int = 2

    def __post_init__(self) -> None:
        if (not isinstance(self.max_new_tickets, int) or isinstance(self.max_new_tickets, bool)
                or not 1 <= self.max_new_tickets <= 8
                or not isinstance(self.request_capacity, int) or isinstance(self.request_capacity, bool)
                or self.request_capacity < 0
                or not isinstance(self.max_operational_risk, int)
                or isinstance(self.max_operational_risk, bool)
                or not 0 <= self.max_operational_risk <= 5):
            raise ValueError("invalid bounded decision limits")


class TacticalDecisionEngine:
    """Select bounded technique families without hiding excluded work.

    Sorting is lexicographic: potential impact, reachability and information
    gain descend; operational risk and request cost ascend. The ordering is
    explicit so a score cannot masquerade as proof or coverage.
    """

    def __init__(
        self, policy: EngagementPolicy, *, supported_kinds: Iterable[OpportunityKind],
        limits: DecisionLimits = DecisionLimits(),
    ) -> None:
        self.policy = PolicyEnforcer(policy)
        self.supported_kinds = frozenset(supported_kinds)
        if not self.supported_kinds or any(not isinstance(kind, OpportunityKind)
                                            for kind in self.supported_kinds):
            raise ValueError("at least one typed handler kind is required")
        self.limits = limits

    def decide(
        self, opportunities: Iterable[EvidenceOpportunity], *,
        attempted_ids: frozenset[str] = frozenset(),
    ) -> DecisionBatch:
        items = tuple(opportunities)
        if len(items) > 512 or len({item.opportunity_id for item in items}) != len(items):
            raise ValueError("decision slice must contain at most 512 distinct opportunities")
        ordered = sorted(items, key=lambda item: (
            -item.potential_impact, -item.reachability, -item.information_gain,
            item.operational_risk, item.estimated_requests, item.opportunity_id,
        ))
        remaining = min(self.limits.request_capacity, self.policy.policy.max_requests)
        capacity = remaining
        selected = 0
        decisions: list[WorkDecision] = []
        for item in ordered:
            if (item.evidence_tier is EvidenceTier.INFERRED
                    and item.kind is not OpportunityKind.ROUTE_VALIDATION):
                state, reason = DecisionState.INFERRED_ONLY, "route has no observed request/response"
            elif item.potential_impact == 0:
                state, reason = DecisionState.NO_PROTECTED_EFFECT, "no plausible protected effect"
            elif item.kind not in self.supported_kinds:
                state, reason = DecisionState.UNSUPPORTED, "no registered bounded technique handler"
            elif item.opportunity_id in attempted_ids:
                state, reason = DecisionState.ALREADY_ATTEMPTED, "opportunity already attempted"
            elif item.persona not in self.policy.policy.allowed_personas:
                state, reason = DecisionState.OUT_OF_SCOPE, "persona is outside engagement policy"
            elif (item.kind in {OpportunityKind.CROSS_PERSONA_READ, OpportunityKind.INPUT_BOUNDARY,
                                OpportunityKind.ROUTE_VALIDATION}
                  and not {"authenticate", "read"}.issubset(
                      self.policy.policy.allowed_actions)):
                state, reason = DecisionState.OUT_OF_SCOPE, "authenticated read is outside engagement policy"
            elif (item.kind is OpportunityKind.WORKFLOW_GATE
                  and (not {"authenticate", "read", "approve"}.issubset(
                      self.policy.policy.allowed_actions)
                       or not self.policy.policy.allow_mutations)):
                state, reason = DecisionState.OUT_OF_SCOPE, "approval mutation is outside engagement policy"
            else:
                try:
                    self.policy.check_url(item.target_url)
                    self.policy.check_window()
                except PolicyBlocked:
                    state, reason = DecisionState.OUT_OF_SCOPE, "target or window is outside engagement policy"
                else:
                    if item.operational_risk > self.limits.max_operational_risk:
                        state, reason = DecisionState.UNSUPPORTED, "operational risk exceeds this handler's bound"
                    elif selected >= self.limits.max_new_tickets:
                        state, reason = DecisionState.FANOUT, "ticket fan-out cap reached"
                    elif item.estimated_requests > remaining:
                        state, reason = DecisionState.BUDGET, "insufficient remaining request capacity"
                    else:
                        state, reason = DecisionState.SELECTED, "observed, in scope and within controller bounds"
                        selected += 1
                        remaining -= item.estimated_requests
            decisions.append(WorkDecision(item, state, reason))
        return DecisionBatch(
            decisions=tuple(decisions), selected_count=selected,
            observed_denominator=sum(item.evidence_tier is EvidenceTier.OBSERVED for item in items),
            inferred_count=sum(item.evidence_tier is EvidenceTier.INFERRED for item in items),
            request_capacity_reserved=capacity - remaining,
        )
