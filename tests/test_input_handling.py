"""Controlled SQL input handling with fresh-context independent proof."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.artifacts import ArtifactStore  # noqa: E402
from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy  # noqa: E402
from swarm_harness.input_handling import (  # noqa: E402
    InputSearchPlan,
    _urls,
    hunt_input_search,
    verify_input_search,
)
from swarm_harness.input_target import LocalInputTarget, start_input_target  # noqa: E402


def policy_for(target: LocalInputTarget, **overrides: object) -> EngagementPolicy:
    values = dict(
        engagement_id="local-input-proof",
        allowed_origins=(target.base_url,),
        allowed_personas=("alice", "bob", "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=24,
        allow_mutations=True,  # Local POST /login creates only a test session.
    )
    values.update(overrides)
    return EngagementPolicy(**values)


def plan_for(target: LocalInputTarget, **overrides: object) -> InputSearchPlan:
    values = dict(
        base_url=target.base_url,
        owner_persona="alice",
        attacker_persona="bob",
        owner_tenant="tenant-a",
        attacker_tenant="tenant-b",
        owner_record_id="rec-a",
        attacker_record_id="rec-b",
        expected_owner_canary=target.state.alice_canary,
        owner_password=target.credentials.alice_password,
        attacker_password=target.credentials.bob_password,
    )
    values.update(overrides)
    return InputSearchPlan(**values)


class InputHandlingTests(unittest.TestCase):
    def test_exact_canary_hunt_and_fresh_independent_verification(self) -> None:
        with start_input_target() as target, tempfile.TemporaryDirectory() as root:
            policy, plan = policy_for(target), plan_for(target)
            hunter_artifacts = ArtifactStore(Path(root) / "hunter")
            verifier_artifacts = ArtifactStore(Path(root) / "verifier")

            hunted = hunt_input_search(policy, plan, hunter_artifacts)
            self.assertEqual(hunted.status, CandidateStatus.CANDIDATE, hunted.reason)
            self.assertIsNotNone(hunted.candidate)
            candidate = hunted.candidate
            assert candidate is not None
            self.assertEqual(len(hunted.steps), 11)
            self.assertEqual(len(candidate.proof_artifacts), 1)
            self.assertEqual(len(candidate.control_artifacts), 4)
            self.assertEqual(len(candidate.baseline_artifacts), 4)
            self.assertTrue(all(step.exchange.pinned_ip == "127.0.0.1" for step in hunted.steps))
            for step in hunted.steps:
                self.assertEqual(hunter_artifacts.get(step.artifact_sha256), step.exchange.artifact_bytes())
            self.assertIn(target.state.alice_canary.encode(), hunted.steps[-1].exchange.response_body)

            verified = verify_input_search(candidate, hunted.hunter_ticket, policy, plan, verifier_artifacts)
            self.assertEqual(verified.status, CandidateStatus.VERIFIED, verified.reason)
            self.assertEqual(verified.protected_canary, target.state.alice_canary)
            self.assertNotEqual(candidate.ticket_id, verified.verifier_ticket_id)
            self.assertEqual(len(verified.steps), 11)
            self.assertEqual(
                [step.name for step in verified.steps[-5:]],
                ["false_predicate_control", "wrong_value_control", "protected_route_control", "unauthenticated_control", "candidate_read"],
            )
            self.assertEqual([step.exchange.status for step in verified.steps[-5:]], [200, 200, 200, 401, 200])
            hunter_bob_login = next(step for step in hunted.steps if step.name == "login_bob")
            verifier_bob_login = next(step for step in verified.steps if step.name == "login_bob")
            hunter_token = json.loads(hunter_bob_login.exchange.response_body)["access_token"]
            verifier_token = json.loads(verifier_bob_login.exchange.response_body)["access_token"]
            self.assertNotEqual(hunter_token, verifier_token)
            self.assertNotIn(target.credentials.alice_password, repr(hunted))
            self.assertNotIn(target.credentials.bob_password, repr(verified))

    def test_matched_false_predicate_rejects_noisy_200(self) -> None:
        with start_input_target() as target, tempfile.TemporaryDirectory() as root:
            policy, plan = policy_for(target), plan_for(target)
            hunted = hunt_input_search(policy, plan, ArtifactStore(Path(root) / "hunter"))
            assert hunted.candidate is not None
            target.state.force_false_positive = True

            rejected = verify_input_search(
                hunted.candidate, hunted.hunter_ticket, policy, plan,
                ArtifactStore(Path(root) / "verifier"),
            )
            self.assertEqual(rejected.status, CandidateStatus.REJECTED)
            self.assertIn("false_predicate_control", rejected.reason)
            self.assertNotIn("candidate_read", [step.name for step in rejected.steps])

    def test_parameterized_route_and_wrong_canary_do_not_become_findings(self) -> None:
        with start_input_target() as target, tempfile.TemporaryDirectory() as root:
            policy = policy_for(target)
            protected_plan = plan_for(target, candidate_route="/api/search")
            protected_hunt = hunt_input_search(policy, protected_plan, ArtifactStore(Path(root) / "protected"))
            self.assertEqual(protected_hunt.status, CandidateStatus.REJECTED)
            self.assertIsNone(protected_hunt.candidate)
            self.assertIn("candidate_read", protected_hunt.reason)

            wrong_plan = plan_for(target, expected_owner_canary="canary-a-wrongvalue000000000000")
            wrong_hunt = hunt_input_search(policy, wrong_plan, ArtifactStore(Path(root) / "wrong"))
            self.assertEqual(wrong_hunt.status, CandidateStatus.REJECTED)
            self.assertIn("controlled canary did not match", wrong_hunt.reason)
            self.assertEqual(wrong_hunt.steps[-1].name, "owner_baseline")

    def test_verifier_rejects_forged_binding_without_sending_requests(self) -> None:
        with start_input_target() as target, tempfile.TemporaryDirectory() as root:
            policy, plan = policy_for(target), plan_for(target)
            hunted = hunt_input_search(policy, plan, ArtifactStore(Path(root) / "hunter"))
            assert hunted.candidate is not None
            bad_candidate = replace(hunted.candidate, engagement_id="another-engagement")
            rejected = verify_input_search(
                bad_candidate, hunted.hunter_ticket, policy, plan,
                ArtifactStore(Path(root) / "verifier"),
            )
            self.assertEqual(rejected.status, CandidateStatus.REJECTED)
            self.assertEqual(rejected.steps, ())
            bad_ticket = replace(hunted.hunter_ticket, target_url=target.base_url + "/api/search")
            route_rejected = verify_input_search(
                hunted.candidate, bad_ticket, policy, plan,
                ArtifactStore(Path(root) / "verifier"),
            )
            self.assertEqual(route_rejected.status, CandidateStatus.REJECTED)
            self.assertIn("route or predicate", route_rejected.reason)
            self.assertEqual(route_rejected.steps, ())

    def test_missing_auth_or_budget_blocks_instead_of_false_negative(self) -> None:
        with start_input_target() as target, tempfile.TemporaryDirectory() as root:
            plan = plan_for(target)
            no_auth = policy_for(target, allowed_actions=("read",))
            blocked_auth = hunt_input_search(no_auth, plan, ArtifactStore(Path(root) / "no-auth"))
            self.assertEqual(blocked_auth.status, CandidateStatus.BLOCKED)
            self.assertEqual(blocked_auth.steps, ())

            low_budget = policy_for(target, max_requests=10)
            blocked_budget = hunt_input_search(low_budget, plan, ArtifactStore(Path(root) / "low-budget"))
            self.assertEqual(blocked_budget.status, CandidateStatus.BLOCKED)
            self.assertEqual(blocked_budget.steps, ())

    def test_target_is_sqlite_backed_and_control_query_is_parameterized(self) -> None:
        with start_input_target() as target:
            row = target.state.db.execute("SELECT id,tenant,secret FROM records WHERE id=?", ("rec-a",)).fetchone()
            self.assertEqual(row["secret"], target.state.alice_canary)
            payload = _urls(plan_for(target))["true"]
            self.assertIn("%27", payload)
            self.assertEqual(target.state.search("tenant-b", "Bob", vulnerable=False)[0]["id"], "rec-b")
            self.assertEqual(target.state.search("tenant-b", "Bob", vulnerable=True)[0]["id"], "rec-b")


if __name__ == "__main__":
    unittest.main()
