"""Target, controls, independent proof and cleanup for one file boundary."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy
from swarm_harness.file_handling import (
    FileWritePlan,
    hunt_file_write,
    make_file_hunter_ticket,
    verify_file_write,
)
from swarm_harness.file_target import FileTarget, start_file_test_server


def policy_for(target: FileTarget, **overrides: object) -> EngagementPolicy:
    fields = dict(
        engagement_id="local-file-proof",
        allowed_origins=(target.base_url,),
        allowed_personas=("alice", "bob", "unauthenticated", "fixture-controller"),
        allowed_actions=("authenticate", "read", "upload", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=24,
        allow_mutations=True,
    )
    fields.update(overrides)
    return EngagementPolicy(**fields)


def plan_for(target: FileTarget, **overrides: object) -> FileWritePlan:
    fields = dict(
        base_url=target.base_url,
        attacker_password=target.credentials.alice_password,
        owner_password=target.credentials.bob_password,
        cleanup_token=target.state.cleanup_token,
        expected_attacker_marker=target.state.alice_marker,
        expected_owner_marker=target.state.bob_marker,
        hunter_canary=b"audit-canary-hunter-controlled-file-write",
    )
    fields.update(overrides)
    return FileWritePlan(**fields)


def fabricated_candidate(policy: EngagementPolicy, ticket_id: str) -> Candidate:
    return Candidate(
        engagement_id=policy.engagement_id,
        ticket_id=ticket_id,
        protected_effect="Alice may overwrite Bob's marker",
        proof_artifacts=("hunter-write",),
        control_artifacts=("hunter-protected-denial",),
        baseline_artifacts=("hunter-bob-before",),
        owner_persona="bob",
        attacker_persona="alice",
    )


class FileWriteProofTests(unittest.TestCase):
    def test_controlled_cross_tenant_write_and_fresh_verification(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target)
            ticket = make_file_hunter_ticket(policy, plan)

            hunted = hunt_file_write(policy, plan, ticket)
            self.assertEqual(hunted.status, CandidateStatus.NEEDS_VERIFICATION, hunted.reason)
            self.assertIsNotNone(hunted.candidate)
            self.assertTrue(hunted.cleanup_verified)
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], target.state.bob_marker)
            self.assertEqual(len(hunted.candidate.proof_artifacts), 2)
            self.assertEqual(
                [step.exchange.status for step in hunted.steps if step.name in {
                    "wrong_filename_control", "protected_route_control", "candidate_write"
                }], [404, 400, 201],
            )

            verified = verify_file_write(hunted.candidate, policy, plan, ticket)
            self.assertEqual(verified.status, CandidateStatus.VERIFIED, verified.reason)
            self.assertNotEqual(verified.verifier_ticket_id, ticket.ticket_id)
            self.assertTrue(verified.cleanup_verified)
            self.assertIsNotNone(verified.written_canary_sha256)
            self.assertEqual(len(verified.exchanges), 17)
            self.assertEqual([step.name for step in verified.steps][-2:], ["cleanup", "cleanup_readback"])
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], target.state.bob_marker)
            self.assertEqual(target.state.files[("tenant-a", "marker.txt")], target.state.alice_marker)
            statuses = {step.name: step.exchange.status for step in verified.steps}
            self.assertEqual(statuses["verifier_unauthenticated"], 401)
            self.assertEqual(statuses["verifier_wrong_filename"], 404)
            self.assertEqual(statuses["verifier_protected_route"], 400)
            self.assertEqual(statuses["verifier_candidate_write"], 201)
            self.assertNotIn(target.credentials.alice_password, repr(verified))

    def test_protected_route_candidate_is_rejected_with_cleanup(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, candidate_route="/api/files/upload")
            ticket = make_file_hunter_ticket(policy, plan)
            result = verify_file_write(fabricated_candidate(policy, ticket.ticket_id), policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertIn("Wrong-filename control", result.reason)
            self.assertTrue(result.cleanup_verified)
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], target.state.bob_marker)

    def test_wrong_owner_baseline_blocks_without_overwriting_fixture(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, expected_owner_marker=b"incorrect-bob-marker")
            ticket = make_file_hunter_ticket(policy, plan)
            result = hunt_file_write(policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.REJECTED)
            self.assertIsNone(result.candidate)
            self.assertEqual([step.name for step in result.steps][-1], "owner_before")
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], target.state.bob_marker)

    def test_cleanup_failure_blocks_candidate_after_observed_write(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target)
            plan = plan_for(target, cleanup_token="deliberately-wrong")
            ticket = make_file_hunter_ticket(policy, plan)
            result = hunt_file_write(policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.BLOCKED)
            self.assertFalse(result.cleanup_verified)
            self.assertIsNone(result.candidate)
            self.assertIn("cleanup", result.reason.lower())
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], plan.hunter_canary)

    def test_budget_and_candidate_binding_fail_closed(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target, max_requests=16)
            plan = plan_for(target)
            ticket = make_file_hunter_ticket(policy, plan)
            candidate = fabricated_candidate(policy, ticket.ticket_id)
            blocked = verify_file_write(candidate, policy, plan, ticket)
            self.assertEqual(blocked.status, CandidateStatus.BLOCKED)
            self.assertEqual(blocked.exchanges, ())

            full_policy = policy_for(target)
            full_ticket = make_file_hunter_ticket(full_policy, plan)
            mismatched = fabricated_candidate(full_policy, "unrelated-ticket")
            rejected = verify_file_write(mismatched, full_policy, plan, full_ticket)
            self.assertEqual(rejected.status, CandidateStatus.REJECTED)
            self.assertEqual(rejected.exchanges, ())

    def test_excluded_upload_route_blocks_before_mutation(self) -> None:
        with start_file_test_server() as target:
            policy = policy_for(target, excluded_path_prefixes=("/api/files/upload",))
            plan = plan_for(target)
            ticket = make_file_hunter_ticket(policy, plan)
            result = hunt_file_write(policy, plan, ticket)
            self.assertEqual(result.status, CandidateStatus.BLOCKED)
            self.assertIn("excluded", result.reason.lower())
            self.assertIsNone(result.candidate)
            self.assertFalse(result.cleanup_verified)
            self.assertEqual(target.state.files[("tenant-b", "marker.txt")], target.state.bob_marker)


if __name__ == "__main__":
    unittest.main()
