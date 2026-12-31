from __future__ import annotations

import json
from pathlib import Path

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.mapping import PrerequisiteClaim, WorkflowMapper
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.workflow_capture import WorkflowRecorder


def test_authenticated_workflow_mapping_from_live_local_traffic(tmp_path: Path) -> None:
    with start_test_server() as target:
        base = target.base_url
        policy = PolicyEnforcer(
            EngagementPolicy(
                engagement_id="local-workflow",
                allowed_origins=(base,),
                allowed_personas=("alice",),
                allowed_actions=("login", "read", "create_canary", "submit_canary"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=15,
                allow_mutations=True,
            )
        )
        mission = MissionTicket(
            engagement_id="local-workflow",
            target_url=f"{base}/api/drafts",
            persona="alice",
            hypothesis="Map draft creation and submission",
            permitted_tools=("http",),
            permitted_actions=("login", "read", "create_canary", "submit_canary"),
            expected_evidence=("raw_http", "authoritative_readback"),
            success_criterion="Observed create and submit with read-back",
            stop_criterion="Request budget exhausted or control mismatch",
            request_budget=15,
            request_allowlist=(
                ("POST", f"{base}/login"),
                ("GET", f"{base}/api/me"),
                ("GET", f"{base}/api/projects"),
                ("POST", f"{base}/api/drafts"),
                ("POST", f"{base}/api/drafts/draft-1/submit"),
                ("GET", f"{base}/api/drafts/draft-1"),
            ),
            resource_locks=("alice", "draft-1"),
            persistent_action=True,
        )
        executor = HttpExecutor(policy)
        mapper = WorkflowMapper()
        recorder = WorkflowRecorder(ArtifactStore(tmp_path / "artifacts"), mapper)
        login = executor.request(
            mission,
            method="POST",
            url=f"{base}/login",
            action="login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "alice", "password": target.credentials.alice_password}).encode(),
        )
        assert login.status == 200
        token = json.loads(login.response_body)["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        me = executor.request(mission, method="GET", url=f"{base}/api/me", action="read", headers=headers)
        assert me.status == 200
        recorder.record(me, persona_id="alice", tenant_id="tenant-a", session_id="alice-session", action_id="profile", source="local_http")
        projects = executor.request(mission, method="GET", url=f"{base}/api/projects", action="read", headers=headers)
        assert projects.status == 200
        recorder.record(projects, persona_id="alice", tenant_id="tenant-a", session_id="alice-session", action_id="projects", source="local_http")
        missing_submit = executor.request(
            mission,
            method="POST",
            url=f"{base}/api/drafts/draft-1/submit",
            action="submit_canary",
            headers={**headers, "Content-Type": "application/json", "Idempotency-Key": "submit-control"},
            body=b"{}",
        )
        assert missing_submit.status == 404
        control = recorder.record(
            missing_submit, persona_id="alice", tenant_id="tenant-a",
            session_id="alice-session", action_id="submit_without_create", source="local_http",
        )
        create = executor.request(
            mission,
            method="POST",
            url=f"{base}/api/drafts",
            action="create_canary",
            headers={**headers, "Content-Type": "application/json", "Idempotency-Key": "create-1"},
            body=b'{"title":"canary-workflow"}',
        )
        assert create.status == 201
        created = recorder.record(create, persona_id="alice", tenant_id="tenant-a", session_id="alice-session", action_id="create_draft", source="local_http")
        before = executor.request(mission, method="GET", url=f"{base}/api/drafts/draft-1", action="read", headers=headers)
        assert json.loads(before.response_body)["status"] == "draft"
        before_capture = recorder.record(before, persona_id="alice", tenant_id="tenant-a", session_id="alice-session", action_id="read_before", source="local_http", object_id="draft-1")
        submit = executor.request(
            mission,
            method="POST",
            url=f"{base}/api/drafts/draft-1/submit",
            action="submit_canary",
            headers={**headers, "Content-Type": "application/json", "Idempotency-Key": "submit-1"},
            body=b"{}",
        )
        assert submit.status == 200
        after = executor.request(mission, method="GET", url=f"{base}/api/drafts/draft-1", action="read", headers=headers)
        assert json.loads(after.response_body)["status"] == "submitted"
        after_capture = recorder.record(after, persona_id="alice", tenant_id="tenant-a", session_id="alice-session", action_id="read_after", source="local_http", object_id="draft-1")
        submitted = recorder.record(
            submit,
            persona_id="alice", tenant_id="tenant-a", session_id="alice-session",
            action_id="submit_draft", source="local_http", object_id="draft-1",
            state_before="draft", state_after="submitted",
            state_before_artifact_id=before_capture.response_artifact_id,
            state_after_artifact_id=after_capture.response_artifact_id,
        )
        mapper.add_prerequisite(
            PrerequisiteClaim(
                persona_id="alice", tenant_id="tenant-a",
                prerequisite_action_id="create_draft", dependent_action_id="submit_draft",
                status="supported", evidence_hashes=(control.evidence_hash, created.evidence_hash, submitted.evidence_hash),
                rationale="Missing draft returned 404; creating it enabled submission",
            )
        )
        snapshot = mapper.snapshot(persona_id="alice")
        assert snapshot["capture_count"] == 7
        assert any(item["status"] == "observed_readback" and item["to"] == "submitted" for item in snapshot["state_transitions"])
        assert any(item["status"] == "supported" for item in snapshot["prerequisites"])
        assert not any("Bearer " in str(item) for item in snapshot["routes"])
