"""Local entitlement bypass with concrete value and independent proof."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.business_logic import (
    CreditReplayPlan,
    hunt_credit_replay,
    make_credit_hunter_ticket,
    verify_credit_replay,
)
from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy
from swarm_harness.local_target import LocalTarget, start_test_server


def policy_for(target: LocalTarget, **overrides: object) -> EngagementPolicy:
    values = dict(
        engagement_id="local-credit-proof",
        allowed_origins=(target.base_url,),
        allowed_personas=("alice", "unauthenticated", "fixture-controller"),
        allowed_actions=("authenticate", "read", "claim", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=24,
        allow_mutations=True,
    )
    values.update(overrides)
    return EngagementPolicy(**values)


def plan_for(target: LocalTarget, **overrides: object) -> CreditReplayPlan:
    values = dict(
        base_url=target.base_url,
        persona="alice",
        tenant="tenant-a",
        password=target.credentials.alice_password,
        cleanup_token=target.state.cleanup_token,
        expected_start_balance=0,
        credit_amount=25,
    )
    values.update(overrides)
    return CreditReplayPlan(**values)


def fabricated_candidate(policy: EngagementPolicy, ticket_id: str) -> Candidate:
    return Candidate(
        engagement_id=policy.engagement_id,
        ticket_id=ticket_id,
        protected_effect="Claimed duplicate grant",
        proof_artifacts=("hunter-claim",),
        control_artifacts=("hunter-protected-control",),
        baseline_artifacts=("hunter-before",),
        owner_persona="alice",
        attacker_persona="alice",
    )


class CreditReplayTests(unittest.TestCase):
    def test_hunter_and_fresh_verifier_prove_duplicate_credit_and_cleanup(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target)
            ticket = make_credit_hunter_ticket(policy, plan)

            hunt = hunt_credit_replay(policy, plan, ticket)
            self.assertEqual(hunt.status, CandidateStatus.NEEDS_VERIFICATION, hunt.reason)
            self.assertIsNotNone(hunt.candidate)
            self.assertEqual((hunt.before_balance, hunt.after_balance), (0, 50))
            self.assertTrue(hunt.cleanup_verified)
            self.assertEqual(target.state.balances["alice"], 0)
            self.assertEqual([x.status for x in hunt.exchanges if x.url.endswith("/api/credits/claim")], [201, 409])
            self.assertEqual(len(hunt.candidate.proof_artifacts), 2)

            verified = verify_credit_replay(hunt.candidate, policy, plan, ticket)
            self.assertEqual(verified.status, CandidateStatus.VERIFIED, verified.reason)
            self.assertNotEqual(verified.verifier_ticket_id, ticket.ticket_id)
            self.assertEqual((verified.before_balance, verified.after_balance), (0, 50))
            self.assertTrue(verified.cleanup_verified)
            self.assertEqual(target.state.balances["alice"], 0)
            self.assertNotIn("alice_password", repr(verified))
            self.assertEqual([x.status for x in verified.exchanges if x.url.endswith("/api/credits/claim")], [201, 409])
            self.assertEqual([step.name for step in verified.steps][-2:], ["cleanup", "cleanup_readback"])
            self.assertEqual(len(verified.exchanges), 13)

    def test_protected_candidate_route_is_not_reportable(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, candidate_route="/api/credits/claim")
            ticket = make_credit_hunter_ticket(policy, plan)
            candidate = fabricated_candidate(policy, ticket.ticket_id)
            verified = verify_credit_replay(candidate, policy, plan, ticket)

            self.assertEqual(verified.status, CandidateStatus.REJECTED)
            self.assertIn("verifier_candidate_replay", verified.reason)
            self.assertTrue(verified.cleanup_verified)
            self.assertEqual(target.state.balances["alice"], 0)

    def test_wrong_credit_value_rejected_and_mutation_cleaned(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, credit_amount=30)
            ticket = make_credit_hunter_ticket(policy, plan)
            hunt = hunt_credit_replay(policy, plan, ticket)

            self.assertEqual(hunt.status, CandidateStatus.REJECTED)
            self.assertIsNone(hunt.candidate)
            self.assertTrue(hunt.cleanup_verified)
            self.assertEqual(target.state.balances["alice"], 0)

    def test_dirty_baseline_blocks_without_overwriting_existing_value(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, expected_start_balance=10)
            ticket = make_credit_hunter_ticket(policy, plan)
            hunt = hunt_credit_replay(policy, plan, ticket)
            self.assertEqual(hunt.status, CandidateStatus.BLOCKED)
            self.assertEqual(hunt.before_balance, 0)
            self.assertFalse(hunt.cleanup_verified)
            self.assertEqual(target.state.balances["alice"], 0)

    def test_cleanup_failure_blocks_candidate_even_after_effect(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, cleanup_token="deliberately-wrong")
            ticket = make_credit_hunter_ticket(policy, plan)
            hunt = hunt_credit_replay(policy, plan, ticket)
            self.assertEqual(hunt.status, CandidateStatus.BLOCKED)
            self.assertIsNone(hunt.candidate)
            self.assertFalse(hunt.cleanup_verified)
            self.assertIn("cleanup", hunt.reason.lower())
            self.assertEqual(target.state.balances["alice"], 50)

    def test_low_request_budget_blocks_independent_run(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target, max_requests=12)
            plan = plan_for(target)
            ticket = make_credit_hunter_ticket(policy, plan)
            candidate = fabricated_candidate(policy, ticket.ticket_id)
            result = verify_credit_replay(candidate, policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.BLOCKED)
            self.assertEqual(result.exchanges, ())
            self.assertEqual(target.state.balances["alice"], 0)

    def test_candidate_cannot_be_rebound_to_another_hunter_ticket(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target)
            ticket = make_credit_hunter_ticket(policy, plan)
            candidate = fabricated_candidate(policy, "someone-else")
            result = verify_credit_replay(candidate, policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertEqual(result.exchanges, ())


if __name__ == "__main__":
    unittest.main()
