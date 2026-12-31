"""Actual headless-browser stored-XSS execution and falsifying controls."""

from __future__ import annotations

import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.artifacts import ArtifactStore  # noqa: E402
from swarm_harness.client_side import find_chrome, hunt_stored_xss, verify_stored_xss  # noqa: E402
from swarm_harness.client_target import LocalBrowserTarget, start_browser_target  # noqa: E402
from swarm_harness.contracts import CandidateStatus, EngagementPolicy  # noqa: E402


def policy_for(target: LocalBrowserTarget, **overrides: object) -> EngagementPolicy:
    values = dict(
        engagement_id="local-browser-proof",
        allowed_origins=(target.base_url,),
        allowed_personas=("alice", "bob", "unauthenticated"),
        allowed_actions=("authenticate", "send_message", "browse", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=50,
        max_concurrency=1,
        allow_mutations=True,
    )
    values.update(overrides)
    return EngagementPolicy(**values)


@unittest.skipUnless(find_chrome(), "headless Chrome is required for browser execution tests")
class ClientSideTests(unittest.TestCase):
    def test_stored_payload_executes_only_in_authenticated_vulnerable_view(self) -> None:
        with start_browser_target() as target, tempfile.TemporaryDirectory() as root:
            policy = policy_for(target)
            hunter_artifacts = ArtifactStore(Path(root) / "hunter")
            verifier_artifacts = ArtifactStore(Path(root) / "verifier")

            hunted = hunt_stored_xss(target, policy, hunter_artifacts)
            self.assertEqual(hunted.status, CandidateStatus.CANDIDATE, hunted.reason)
            self.assertIsNotNone(hunted.candidate)
            self.assertTrue(hunted.cleanup_confirmed)
            self.assertEqual(target.state.messages, {})
            self.assertEqual(target.state.callbacks_for(hunted.nonce), ({"nonce": hunted.nonce, "viewer": "alice"},))
            self.assertTrue(any("protected_dom" == step.name for step in hunted.steps))
            self.assertTrue(any("vulnerable_dom" == step.name for step in hunted.steps))
            raw_browser_artifacts = [hunter_artifacts.get(step.artifact_sha256) for step in hunted.steps if step.name.startswith("vulnerable_http")]
            self.assertTrue(any(b"/__canary" in raw and b"Cookie" in raw for raw in raw_browser_artifacts))

            assert hunted.candidate is not None
            verified = verify_stored_xss(
                target, policy, hunted.candidate, hunted.hunter_ticket, verifier_artifacts
            )
            self.assertEqual(verified.status, CandidateStatus.VERIFIED, verified.reason)
            self.assertTrue(verified.cleanup_confirmed)
            self.assertNotEqual(verified.verifier_nonce, hunted.nonce)
            self.assertNotEqual(verified.verifier_ticket_id, hunted.hunter_ticket.ticket_id)
            self.assertEqual(target.state.messages, {})
            self.assertEqual(target.state.callbacks_for(verified.verifier_nonce), ({"nonce": verified.verifier_nonce, "viewer": "alice"},))
            self.assertNotIn(target.credentials.alice_password, repr(hunted))
            self.assertNotIn(target.credentials.bob_password, repr(verified))

    def test_protected_renderer_rejects_candidate_and_cleans_up(self) -> None:
        with start_browser_target() as target, tempfile.TemporaryDirectory() as root:
            target.state.disable_vulnerable_render = True
            hunted = hunt_stored_xss(target, policy_for(target), ArtifactStore(root))
            self.assertEqual(hunted.status, CandidateStatus.REJECTED)
            self.assertIsNone(hunted.candidate)
            self.assertIn("canary effect", hunted.reason)
            self.assertTrue(hunted.cleanup_confirmed)
            self.assertEqual(target.state.callbacks_for(hunted.nonce), ())
            self.assertEqual(target.state.messages, {})

    def test_safe_view_callback_noise_fails_false_control(self) -> None:
        with start_browser_target() as target, tempfile.TemporaryDirectory() as root:
            target.state.force_callback_on_safe_view = True
            hunted = hunt_stored_xss(target, policy_for(target), ArtifactStore(root))
            self.assertEqual(hunted.status, CandidateStatus.REJECTED)
            self.assertIsNone(hunted.candidate)
            self.assertIn("protected view triggered", hunted.reason)
            self.assertTrue(hunted.cleanup_confirmed)
            self.assertEqual(target.state.messages, {})

    def test_missing_auth_or_browser_action_blocks_without_false_negative(self) -> None:
        with start_browser_target() as target, tempfile.TemporaryDirectory() as root:
            no_login = policy_for(target, allowed_actions=("send_message", "browse", "cleanup"))
            blocked_login = hunt_stored_xss(target, no_login, ArtifactStore(Path(root) / "no-login"))
            self.assertEqual(blocked_login.status, CandidateStatus.BLOCKED)
            self.assertIsNone(blocked_login.candidate)
            self.assertEqual(blocked_login.steps, ())

            no_browser = policy_for(target, allowed_actions=("authenticate", "send_message", "cleanup"))
            blocked_browser = hunt_stored_xss(target, no_browser, ArtifactStore(Path(root) / "no-browser"))
            self.assertEqual(blocked_browser.status, CandidateStatus.BLOCKED)
            self.assertIsNone(blocked_browser.candidate)
            self.assertEqual(blocked_browser.steps, ())
            self.assertFalse(blocked_browser.cleanup_confirmed)
            self.assertEqual(target.state.messages, {})

    def test_verifier_rejects_forged_binding_without_browser_or_mutation(self) -> None:
        with start_browser_target() as target, tempfile.TemporaryDirectory() as root:
            policy = policy_for(target)
            hunted = hunt_stored_xss(target, policy, ArtifactStore(Path(root) / "hunter"))
            assert hunted.candidate is not None
            count_before = len(target.state.traffic)
            forged = replace(hunted.candidate, engagement_id="another-engagement")
            rejected = verify_stored_xss(
                target, policy, forged, hunted.hunter_ticket,
                ArtifactStore(Path(root) / "verifier"),
            )
            self.assertEqual(rejected.status, CandidateStatus.REJECTED)
            self.assertEqual(rejected.steps, ())
            self.assertEqual(len(target.state.traffic), count_before)


if __name__ == "__main__":
    unittest.main()
