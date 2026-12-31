"""Planner rejects invented owner context before a child ticket is admitted."""

from __future__ import annotations

from copy import deepcopy
import json

import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.local_planner import (
    PlanningEvidenceError, make_local_baseline_ticket, plan_local_authz_ticket,
)
from swarm_harness.mapping import WorkflowMapper
from swarm_harness.workflow_capture import WorkflowRecorder


BASE = "http://127.0.0.1:12345"


def _policy() -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="local-planner", allowed_origins=(BASE,),
        allowed_personas=("alice", "bob"),
        allowed_actions=("authenticate", "read", "create_canary", "submit_canary"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=30,
        max_concurrency=2, allow_mutations=True,
    )


def _mapping_ticket() -> MissionTicket:
    return MissionTicket(
        engagement_id="local-planner", target_url=BASE + "/api/drafts",
        persona="alice", hypothesis="map the fixture workflow",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
        expected_evidence=("raw_http", "identity", "owner_list"),
        success_criterion="exact owner context", stop_criterion="control disagreement",
        request_budget=4,
        request_allowlist=(("GET", BASE + "/api/me"), ("GET", BASE + "/api/projects")),
    )


def _snapshot(tmp_path, *, project_auth: str = "Bearer observed-session", owner: str = "alice"):
    artifacts = ArtifactStore(tmp_path / "artifacts")
    mapper = WorkflowMapper()
    recorder = WorkflowRecorder(artifacts, mapper)
    projects = [{"id": "project-a", "owner": owner, "tenant": "tenant-a", "secret": "controlled-canary"}]
    for action, path, auth, payload in (
        ("profile", "/api/me", "Bearer observed-session", {"user": "alice", "tenant": "tenant-a"}),
        ("projects", "/api/projects", project_auth, projects),
    ):
        exchange = CapturedExchange(
            "GET", BASE + path, (("Authorization", auth),), b"", 200, (),
            json.dumps(payload).encode(), "127.0.0.1",
        )
        recorder.record(
            exchange, persona_id="alice", tenant_id="tenant-a",
            session_id="observed-owner-session", action_id=action, source="local_http",
        )
    return artifacts, mapper.snapshot(), projects


def test_planner_requires_exact_identity_and_owner_artifact(tmp_path) -> None:
    artifacts, snapshot, projects = _snapshot(tmp_path)
    mapping = _mapping_ticket()
    baseline = make_local_baseline_ticket(_policy(), BASE)
    first = plan_local_authz_ticket(
        _policy(), mapping, baseline, snapshot, projects, artifacts.get, base_url=BASE,
    )
    second = plan_local_authz_ticket(
        _policy(), mapping, baseline, snapshot, projects, artifacts.get, base_url=BASE,
    )
    assert first.mission == second.mission
    assert first.mission.prerequisites == (mapping.ticket_id, baseline.ticket_id)
    assert first.mission.persona == "bob"
    assert first.owner_project_id == "project-a"
    assert first.owner_canary == "controlled-canary"
    assert len(first.owner_capture_hash) == len(first.identity_capture_hash) == 64
    assert "controlled-canary" not in repr(first)


def test_planner_rejects_forged_snapshot_or_callback_without_child_ticket(tmp_path) -> None:
    artifacts, snapshot, projects = _snapshot(tmp_path)
    mapping = _mapping_ticket()
    baseline = make_local_baseline_ticket(_policy(), BASE)

    forged = deepcopy(snapshot)
    actions = forged["actions"]
    project_action = next(action for action in actions if action["action_id"] == "projects")
    project_action["evidence_hashes"] = ["0" * 64]
    with pytest.raises(PlanningEvidenceError, match="unreadable"):
        plan_local_authz_ticket(_policy(), mapping, baseline, forged, projects, artifacts.get, base_url=BASE)

    forged_body = [{**projects[0], "secret": "invented"}]
    with pytest.raises(PlanningEvidenceError, match="callback differs"):
        plan_local_authz_ticket(
            _policy(), mapping, baseline, snapshot, forged_body, artifacts.get, base_url=BASE,
        )

    without_owner = [{**projects[0], "owner": "bob"}]
    other_artifacts, other_snapshot, _ = _snapshot(tmp_path / "wrong-owner", owner="bob")
    with pytest.raises(PlanningEvidenceError, match="controlled object"):
        plan_local_authz_ticket(
            _policy(), mapping, baseline, other_snapshot, without_owner,
            other_artifacts.get, base_url=BASE,
        )


def test_planner_rejects_session_swap_and_out_of_scope_origin(tmp_path) -> None:
    artifacts, snapshot, projects = _snapshot(tmp_path, project_auth="Bearer other-session")
    mapping = _mapping_ticket()
    baseline = make_local_baseline_ticket(_policy(), BASE)
    with pytest.raises(PlanningEvidenceError, match="identity-verified session"):
        plan_local_authz_ticket(
            _policy(), mapping, baseline, snapshot, projects, artifacts.get, base_url=BASE,
        )

    with pytest.raises(PlanningEvidenceError, match="fixture tickets"):
        plan_local_authz_ticket(
            _policy(), mapping, baseline, snapshot, projects, artifacts.get,
            base_url="http://127.0.0.1:9999",
        )
