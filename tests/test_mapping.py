"""Controls for evidence-driven workflow mapping."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
import unittest
from uuid import uuid4


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.mapping import CapturedExchange, PrerequisiteClaim, WorkflowMapper


BASE_TIME = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def capture(
    label: str,
    *,
    persona: str = "user-a",
    tenant: str = "tenant-a",
    session: str = "session-a",
    action: str = "list_projects",
    url: str = "https://local.test/api/projects?token=never-disclose",
    seconds: int = 0,
    **overrides: object,
) -> CapturedExchange:
    fields = dict(
        evidence_hash=hashlib.sha256(label.encode()).hexdigest(),
        observed_at=BASE_TIME + timedelta(seconds=seconds),
        persona_id=persona,
        tenant_id=tenant,
        session_id=session,
        action_id=action,
        method="GET",
        url=url,
        status_code=200,
        request_artifact_id=f"request-{label}",
        response_artifact_id=f"response-{label}",
        source="captured_browser_traffic",
    )
    fields.update(overrides)
    return CapturedExchange(**fields)


class WorkflowMapperTests(unittest.TestCase):
    def test_isolates_persona_and_session_and_does_not_leak_query_values(self) -> None:
        mapper = WorkflowMapper()
        mapper.ingest(capture("a-list"))
        mapper.ingest(capture(
            "a-open", action="open_project", seconds=2,
            url="https://local.test/api/projects/123?access_token=secret-a",
            object_id="123", owner_persona_id="user-a", owner_tenant_id="tenant-a",
        ))
        mapper.ingest(capture(
            "b-list", persona="user-b", tenant="tenant-b", session="session-b",
            url="https://local.test/api/projects?access_token=secret-b", seconds=1,
        ))

        a = mapper.snapshot(persona_id="user-a")
        b = mapper.snapshot(persona_id="user-b")
        self.assertEqual(a["capture_count"], 2)
        self.assertEqual(b["capture_count"], 1)
        self.assertEqual(len(a["sequence_edges"]), 1)
        self.assertEqual(b["sequence_edges"], [])
        self.assertEqual(a["sequence_edges"][0]["status"], "temporal_only")
        self.assertEqual(a["prerequisites"], [])
        self.assertEqual(a["objects"][0]["ownership_status"], "hint")
        self.assertNotIn("secret-a", repr(a))
        self.assertNotIn("secret-b", repr(b))
        self.assertEqual(a["routes"][1]["template"], "/api/projects/{object_id}")
        self.assertEqual(a["routes"][1]["template_status"], "inferred_template")

    def test_order_does_not_become_prerequisite_and_readback_controls_state_claim(self) -> None:
        mapper = WorkflowMapper()
        draft = capture("draft", action="create_draft", seconds=1)
        submit = capture(
            "submit", action="submit_order", seconds=2,
            state_before="draft", state_after="submitted",
        )
        mapper.ingest(submit)
        mapper.ingest(draft)
        snapshot = mapper.snapshot()
        self.assertEqual(snapshot["sequence_edges"][0]["before_action_id"], "create_draft")
        self.assertEqual(snapshot["state_transitions"][0]["status"], "inferred")
        self.assertEqual(snapshot["prerequisites"], [])

        verified_submit = replace(
            submit,
            capture_id=str(uuid4()),
            evidence_hash=hashlib.sha256(b"submit-with-readback").hexdigest(),
            state_before_artifact_id="read-before",
            state_after_artifact_id="read-after",
        )
        mapper.ingest(verified_submit)
        observed = [
            row for row in mapper.snapshot()["state_transitions"]
            if row["evidence_hash"] == verified_submit.evidence_hash
        ]
        self.assertEqual(observed[0]["status"], "observed_readback")

        mapper.add_prerequisite(PrerequisiteClaim(
            persona_id="user-a", tenant_id="tenant-a",
            prerequisite_action_id="create_draft", dependent_action_id="submit_order",
            status="supported", evidence_hashes=(draft.evidence_hash, verified_submit.evidence_hash),
            rationale="A controlled missing-draft failure and a successful draft baseline",
        ))
        self.assertEqual(mapper.snapshot()["prerequisites"][0]["status"], "supported")

    def test_repeated_capture_is_idempotent_but_hash_conflicts_fail(self) -> None:
        mapper = WorkflowMapper()
        original = capture("same")
        self.assertTrue(mapper.ingest(original))
        self.assertFalse(mapper.ingest(original))
        self.assertEqual(mapper.snapshot()["capture_count"], 1)
        with self.assertRaisesRegex(ValueError, "reused"):
            mapper.ingest(replace(original, persona_id="user-b"))

        # A second request can produce byte-identical raw evidence. Its distinct
        # occurrence must remain visible without storing the bytes twice.
        repeated = replace(
            original, capture_id=str(uuid4()), observed_at=BASE_TIME + timedelta(seconds=1),
        )
        self.assertTrue(mapper.ingest(repeated))
        snapshot = mapper.snapshot()
        self.assertEqual(snapshot["capture_count"], 2)
        self.assertEqual(snapshot["actions"][0]["evidence_hashes"], [
            original.evidence_hash, repeated.evidence_hash,
        ])
        self.assertEqual(snapshot["actions"][0]["capture_ids"], [
            original.capture_id, repeated.capture_id,
        ])

    def test_prerequisite_cannot_cite_other_persona_or_unseen_actions(self) -> None:
        mapper = WorkflowMapper()
        a = capture("a", action="create_draft")
        b = capture("b", persona="user-b", tenant="tenant-b", action="submit_order")
        mapper.ingest(a)
        mapper.ingest(b)
        with self.assertRaisesRegex(ValueError, "identity boundary"):
            mapper.add_prerequisite(PrerequisiteClaim(
                persona_id="user-a", tenant_id="tenant-a",
                prerequisite_action_id="create_draft", dependent_action_id="submit_order",
                status="supported", evidence_hashes=(a.evidence_hash, b.evidence_hash),
                rationale="invalid cross-persona claim",
            ))
        other = capture("other", action="list_projects")
        mapper.ingest(other)
        with self.assertRaisesRegex(ValueError, "both actions"):
            mapper.add_prerequisite(PrerequisiteClaim(
                persona_id="user-a", tenant_id="tenant-a",
                prerequisite_action_id="create_draft", dependent_action_id="submit_order",
                status="supported", evidence_hashes=(a.evidence_hash, other.evidence_hash),
                rationale="missing dependent action",
            ))

        # A content hash can occur in two actions. It cannot by itself identify
        # which action a supported prerequisite is claiming.
        mapper.ingest(replace(
            a, capture_id=str(uuid4()), observed_at=BASE_TIME + timedelta(seconds=1),
            action_id="submit_order",
        ))
        with self.assertRaisesRegex(ValueError, "ambiguous actions"):
            mapper.add_prerequisite(PrerequisiteClaim(
                persona_id="user-a", tenant_id="tenant-a",
                prerequisite_action_id="create_draft", dependent_action_id="submit_order",
                status="supported", evidence_hashes=(a.evidence_hash, other.evidence_hash),
                rationale="raw hash cannot distinguish the two actions",
            ))

    def test_capture_validation_rejects_missing_provenance(self) -> None:
        with self.assertRaisesRegex(ValueError, "timezone"):
            capture("naive", observed_at=BASE_TIME.replace(tzinfo=None))
        with self.assertRaisesRegex(ValueError, "route_template"):
            capture("bad-route", route_template="/api/invoices/{id}")
        with self.assertRaisesRegex(ValueError, "state transition"):
            capture("bad-state", state_before="draft")
        with self.assertRaisesRegex(ValueError, "response_body_sha256"):
            capture("bad-digest", response_body_sha256="not-a-digest")

    def test_matrix_requires_owner_readback_at_exact_endpoint(self) -> None:
        mapper = WorkflowMapper()
        owner = capture(
            "owner", persona="alice", tenant="tenant-a", action="owner_read",
            url="https://local.test/api/projects/project-a?token=hide-me",
            object_id="project-a", owner_persona_id="alice", owner_tenant_id="tenant-a",
            ownership_artifact_id="response-owner", response_artifact_id="response-owner",
            response_body_sha256=hashlib.sha256(b"private").hexdigest(),
        )
        peer = capture(
            "peer", persona="bob", tenant="tenant-b", session="bob-session", action="peer_read",
            url="https://local.test/api/projects/project-a?token=also-hide",
            object_id="project-a", owner_persona_id="alice", owner_tenant_id="tenant-a",
            ownership_artifact_id="response-owner", status_code=200,
            response_body_sha256=hashlib.sha256(b"private").hexdigest(),
        )
        mapper.ingest(peer)
        self.assertEqual(mapper.authorization_matrix()[0]["ownership_status"], "unverified_hint")
        mapper.ingest(owner)
        mapper.ingest(replace(
            owner, capture_id=str(uuid4()),
            evidence_hash=hashlib.sha256(b"new-owner-read").hexdigest(),
            observed_at=BASE_TIME + timedelta(seconds=2),
            response_artifact_id="response-new-owner",
            ownership_artifact_id="response-new-owner",
            response_body_sha256=hashlib.sha256(b"changed-owner-body").hexdigest(),
        ))
        row = next(item for item in mapper.authorization_matrix() if item["persona_id"] == "bob")
        self.assertEqual(row["ownership_status"], "owner_readback_linked")
        self.assertTrue(row["same_body_as_owner"])
        self.assertEqual(row["claim_status"], "observation_only")
        self.assertNotIn("hide-me", repr(mapper.snapshot()))
        self.assertNotIn("also-hide", repr(mapper.snapshot()))


if __name__ == "__main__":
    unittest.main()
