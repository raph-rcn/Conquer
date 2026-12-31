"""Independent cross-tenant proof and falsifying controls on the local target."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from swarm_harness.local_target import LocalTarget, start_test_server
from swarm_harness.verification import CrossTenantReadPlan, verify_cross_tenant_read


def policy_for(target: LocalTarget, **overrides: object) -> EngagementPolicy:
    values = dict(
        engagement_id="local-access-control-proof",
        allowed_origins=(target.base_url,),
        allowed_personas=("alice", "bob", "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=20,
        allow_mutations=True,  # Local POST /login creates only a test session.
    )
    values.update(overrides)
    return EngagementPolicy(**values)


def candidate_for(policy: EngagementPolicy) -> Candidate:
    return Candidate(
        engagement_id=policy.engagement_id,
        ticket_id="hunter-ticket",
        protected_effect="Bob can read Alice's private project canary",
        proof_artifacts=("hunter-cross-read",),
        control_artifacts=("hunter-protected-denial",),
        baseline_artifacts=("hunter-owner-baseline",),
        owner_persona="alice",
        attacker_persona="bob",
    )


def plan_for(target: LocalTarget, **overrides: object) -> CrossTenantReadPlan:
    values = dict(
        base_url=target.base_url,
        owner_persona="alice",
        attacker_persona="bob",
        owner_tenant="tenant-a",
        attacker_tenant="tenant-b",
        owner_object_id="project-a",
        attacker_object_id="project-b",
        expected_owner_canary=target.state.alice_canary,
        owner_password=target.credentials.alice_password,
        attacker_password=target.credentials.bob_password,
        wrong_object_id="definitely-missing-project",
    )
    values.update(overrides)
    return CrossTenantReadPlan(**values)


def hunter_ticket_for(policy: EngagementPolicy, plan: CrossTenantReadPlan) -> MissionTicket:
    target_url = plan.base_url.rstrip("/") + plan.candidate_route.replace("{object_id}", plan.owner_object_id)
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=target_url,
        persona="bob",
        hypothesis="Bob may read Alice's private project",
        permitted_tools=("http_executor",),
        permitted_actions=("read",),
        expected_evidence=("raw_http_exchange",),
        success_criterion="exact owner canary read",
        stop_criterion="controls disagree",
        request_budget=10,
        request_allowlist=(("GET", target_url),),
        ticket_id="hunter-ticket",
    )


def verify(
    target: LocalTarget, policy: EngagementPolicy, plan: CrossTenantReadPlan,
    candidate: Candidate | None = None,
):
    return verify_cross_tenant_read(
        candidate or candidate_for(policy), policy, plan, hunter_ticket_for(policy, plan)
    )


class IndependentVerificationTests(unittest.TestCase):
    def test_exact_cross_tenant_canary_is_independently_verified(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            candidate = candidate_for(policy)
            result = verify(target, policy, plan_for(target), candidate)

            self.assertEqual(result.status, CandidateStatus.VERIFIED, result.reason)
            self.assertNotEqual(result.verifier_ticket_id, candidate.ticket_id)
            self.assertEqual(result.protected_canary, target.state.alice_canary)
            self.assertEqual(len(result.exchanges), 10)
            self.assertEqual(
                [step.name for step in result.steps],
                [
                    "login_alice", "login_bob", "identity_alice", "identity_bob",
                    "owner_baseline", "attacker_baseline", "wrong_object_control",
                    "unauthenticated_control", "protected_route_control", "candidate_read",
                ],
            )
            self.assertEqual([x.status for x in result.exchanges[-4:]], [404, 401, 403, 200])
            self.assertTrue(all(x.pinned_ip == "127.0.0.1" for x in result.exchanges))
            self.assertNotIn(target.credentials.alice_password, repr(result))

    def test_a_200_claim_on_protected_route_is_rejected(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, candidate_route="/api/projects/{object_id}")
            result = verify(target, policy, plan)

            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertIn("candidate_read: expected 200, got 403", result.reason)
            self.assertEqual(len(result.exchanges), 10)
            self.assertIsNone(result.protected_canary)

    def test_wrong_expected_canary_rejects_before_cross_tenant_probe(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            result = verify(
                target, policy, plan_for(target, expected_owner_canary="plausible-but-wrong-canary")
            )

            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertIn("controlled canary did not match", result.reason)
            self.assertEqual([step.name for step in result.steps][-1], "owner_baseline")
            self.assertEqual(len(result.exchanges), 5)

    def test_missing_auth_action_or_request_budget_blocks_without_false_negative(self) -> None:
        with start_test_server() as target:
            no_login_policy = policy_for(target, allowed_actions=("read",))
            blocked_auth = verify(target, no_login_policy, plan_for(target))
            self.assertEqual(blocked_auth.status, CandidateStatus.BLOCKED)
            self.assertIn("action", blocked_auth.reason.lower())
            self.assertEqual(blocked_auth.exchanges, ())

            low_budget_policy = policy_for(target, max_requests=9)
            blocked_budget = verify(target, low_budget_policy, plan_for(target))
            self.assertEqual(blocked_budget.status, CandidateStatus.BLOCKED)
            self.assertEqual(blocked_budget.exchanges, ())

    def test_candidate_from_other_engagement_is_rejected_without_requests(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            candidate = replace(candidate_for(policy), engagement_id="elsewhere")
            result = verify(target, policy, plan_for(target), candidate)
            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertEqual(result.exchanges, ())

    def test_verifier_refuses_to_change_candidate_route(self) -> None:
        with start_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target)
            mismatched_ticket = replace(
                hunter_ticket_for(policy, plan),
                target_url=target.base_url + "/api/projects/project-a",
            )
            result = verify_cross_tenant_read(candidate_for(policy), policy, plan, mismatched_ticket)
            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertIn("route differs", result.reason)
            self.assertEqual(result.exchanges, ())


if __name__ == "__main__":
    unittest.main()
