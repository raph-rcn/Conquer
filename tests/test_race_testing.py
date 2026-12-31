from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import CandidateStatus, EngagementPolicy
from swarm_harness.race_target import start_race_target
from swarm_harness.race_testing import RacePlan, hunt_race, make_race_ticket, verify_race


def _policy(base: str, engagement_id: str = "race-local") -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=(base,),
        allowed_personas=("alice", "unauthenticated"),
        allowed_actions=("authenticate", "read", "redeem", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=40,
        allow_mutations=True,
    )


def test_concurrent_credit_race_has_protected_control_and_independent_readback(tmp_path: Path) -> None:
    with start_race_target() as target:
        policy = _policy(target.base_url)
        plan = RacePlan(target.base_url, target.state.password, target.state.fixture_token)
        ticket = make_race_ticket(policy, plan)
        artifacts = ArtifactStore(tmp_path / "artifacts")
        hunt = hunt_race(policy, plan, ticket, artifacts)
        assert hunt.status is CandidateStatus.NEEDS_VERIFICATION, hunt.reason
        assert hunt.candidate is not None
        assert target.state.snapshot() == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}
        verify = verify_race(hunt.candidate, policy, plan, ticket, artifacts)
        assert verify.status is CandidateStatus.VERIFIED, verify.reason
        assert len(verify.exchanges) >= 11
        assert target.state.snapshot() == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}
        assert all(artifacts.get(ref) for ref in hunt.candidate.proof_artifacts)


def test_protected_route_cannot_be_promoted_to_race_finding(tmp_path: Path) -> None:
    with start_race_target() as target:
        policy = _policy(target.base_url)
        plan = RacePlan(target.base_url, target.state.password, target.state.fixture_token)
        ticket = make_race_ticket(policy, plan)
        artifacts = ArtifactStore(tmp_path / "artifacts")
        hunt = hunt_race(policy, plan, ticket, artifacts)
        assert hunt.candidate is not None
        protected_plan = replace(plan, candidate_path="/api/redeem/protected")
        protected_ticket = make_race_ticket(policy, protected_plan)
        fake_candidate = replace(hunt.candidate, ticket_id=protected_ticket.ticket_id)
        result = verify_race(fake_candidate, policy, protected_plan, protected_ticket, artifacts)
        assert result.status is CandidateStatus.REJECTED
        assert target.state.snapshot() == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}


def test_race_budget_policy_blocks_before_grant(tmp_path: Path) -> None:
    with start_race_target() as target:
        policy = _policy(target.base_url, "race-budget")
        plan = RacePlan(target.base_url, target.state.password, target.state.fixture_token)
        ticket = make_race_ticket(policy, plan)
        blocked_policy = replace(policy, allowed_personas=("unauthenticated",))
        result = hunt_race(blocked_policy, plan, ticket, ArtifactStore(tmp_path / "artifacts"))
        assert result.status is CandidateStatus.BLOCKED
        assert target.state.snapshot() == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}
