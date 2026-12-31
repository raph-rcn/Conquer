"""PostgreSQL and encrypted-artifact controls for local workflow rehydration."""

from __future__ import annotations

import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import pytest

from swarm_harness.brokered_http import BrokeredHttpAdapter
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.local_target import start_test_server
from swarm_harness.mapping import CapturedExchange, PrerequisiteClaim, WorkflowMapper
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket, migrate
from swarm_harness.workflow_capture import WorkflowRecorder
from swarm_harness.workflow_mapping_session import AuthenticatedWorkflowCapture
import swarm_harness.storage as storage_module


def test_real_authenticated_capture_persists_and_rehydrates_without_query_secrets(
    tmp_path: Path,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"workflow_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id,
                allowed_origins=(base,), allowed_personas=("alice",),
                allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=4, max_concurrency=1, allow_mutations=True,
            )
            owner_url = base + "/api/projects/project-a?nonce=demo-query-secret"
            mission = MissionTicket(
                engagement_id=engagement_id, target_url=owner_url, persona="alice",
                hypothesis="record the authenticated owner workflow",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read"),
                expected_evidence=("raw HTTP", "owner readback"),
                success_criterion="exact owner object and tenant readback",
                stop_criterion="identity, ownership, or artifact disagreement",
                request_budget=3,
                request_allowlist=(
                    ("POST", base + "/login"),
                    ("GET", base + "/api/me"),
                    ("GET", owner_url),
                ),
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            assert store.admit_ticket(StoredTicket.from_mission(mission))
            lease = asyncio.run(store.try_lease(mission.ticket_id, "workflow-worker", 30))
            assert lease is not None

            def reserve(requested: MissionTicket, _method: str, _url: str, _action: str) -> None:
                assert requested == mission
                assert store.reserve_requests(lease, 1, uuid4().hex)

            def register(digest: str, size: int) -> None:
                store.record_artifact(
                    digest, size, "application/json", str(artifacts.objects / digest),
                    False, producer_lease=lease,
                )

            mapper = WorkflowMapper()
            recorder = WorkflowRecorder(artifacts, mapper, register)
            broker = BrokeredHttpAdapter(policy, reserve_request=reserve)
            login = broker.authenticate(
                mission, session_id="alice-session", expected_tenant="tenant-a",
                password=target.credentials.alice_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            login_capture = recorder.record(
                login.login_exchange, persona_id="alice", tenant_id="tenant-a",
                session_id="alice-session", action_id="login", source="brokered_http",
            )
            identity_capture = recorder.record(
                login.identity_exchange, persona_id="alice", tenant_id="tenant-a",
                session_id="alice-session", action_id="identity_readback",
                source="brokered_http",
            )
            owner_raw = broker.request(
                login.key, mission, method="GET", url=owner_url, action="read",
            )
            body = json.loads(owner_raw.response_body)
            assert (body["id"], body["owner"], body["tenant"], body["secret"]) == (
                "project-a", "alice", "tenant-a", target.state.alice_canary,
            )
            owner_capture = recorder.record(
                owner_raw, persona_id="alice", tenant_id="tenant-a",
                session_id="alice-session", action_id="owner_readback",
                source="brokered_http", object_id="project-a",
                owner_persona_id="alice", owner_tenant_id="tenant-a",
                owner_response_is_ownership_artifact=True,
            )
            broker.close_session(login.key)

            for capture in (login_capture, identity_capture, owner_capture):
                assert store.record_workflow_capture(lease, capture)
                assert not store.record_workflow_capture(lease, capture)
            repeated = recorder.record(
                owner_raw, persona_id="alice", tenant_id="tenant-a",
                session_id="alice-session", action_id="owner_readback_repeat",
                source="brokered_http", object_id="project-a",
                owner_persona_id="alice", owner_tenant_id="tenant-a",
                owner_response_is_ownership_artifact=True,
            )
            assert repeated.evidence_hash == owner_capture.evidence_hash
            assert repeated.capture_id != owner_capture.capture_id
            assert store.record_workflow_capture(lease, repeated)
            assert not store.record_workflow_capture(lease, repeated)
            claim = PrerequisiteClaim(
                "alice", "tenant-a", "identity_readback", "owner_readback",
                "inferred", (identity_capture.evidence_hash, owner_capture.evidence_hash),
                "captured order only; no falsifying prerequisite control",
            )
            assert store.record_workflow_prerequisite(lease, claim)
            assert not store.record_workflow_prerequisite(lease, claim)

            reloaded = store.load_workflow_mapper()
            snapshot = reloaded.snapshot()
            assert snapshot["capture_count"] == 4
            assert snapshot["route_count"] == 3
            assert snapshot["prerequisites"][0]["status"] == "inferred"
            assert snapshot["authorization_matrix"][0]["ownership_status"] == "owner_readback_linked"
            assert "demo-query-secret" not in json.dumps(snapshot)
            assert target.credentials.alice_password not in json.dumps(snapshot)
            planning = store.planning_snapshot((mission.ticket_id,), limit=2)
            assert planning.captures_truncated
            assert len(planning.captures) == 2
            assert {item.action_id for item in planning.captures} == {
                "owner_readback", "owner_readback_repeat",
            }
            assert planning.events_truncated
            assert planning.highest_event_id >= planning.events[-1].event_id
            next_page = store.planning_snapshot(
                (mission.ticket_id,), after_event_id=planning.events[-1].event_id, limit=2,
            )
            assert next_page.events[0].event_id > planning.events[-1].event_id
            assert "demo-query-secret" not in repr(planning)
            assert target.credentials.alice_password not in repr(planning)
            assert target.credentials.alice_password.encode() not in (
                artifacts.objects / login_capture.evidence_hash
            ).read_bytes()
            with store._connection() as conn:
                saved = conn.execute(
                    "SELECT payload FROM workflow_captures WHERE evidence_hash=%s",
                    (owner_capture.evidence_hash,),
                ).fetchone()
            assert saved is not None and "demo-query-secret" not in json.dumps(saved["payload"])

            with pytest.raises(ValueError, match="metadata disagrees"):
                store.record_workflow_capture(lease, replace(owner_capture, status_code=201))
            with pytest.raises(ValueError, match="capture ID was reused"):
                store.record_workflow_capture(lease, replace(owner_capture, action_id="forged_action"))
            with pytest.raises(ValueError, match="metadata disagrees"):
                store.record_workflow_capture(
                    lease, replace(owner_capture,
                                   request_artifact_id=identity_capture.request_artifact_id),
                )
            with pytest.raises(ValueError, match="persona"):
                store.record_workflow_capture(lease, replace(owner_capture, persona_id="bob"))
            with pytest.raises(ValueError, match="allowlist"):
                store.record_workflow_capture(
                    lease, replace(owner_capture, url=base + "/api/projects/project-b"),
                )
            with pytest.raises(ValueError, match="same-lease"):
                store.record_workflow_prerequisite(
                    lease, replace(claim, evidence_hashes=("0" * 64,)),
                )
            with pytest.raises(ValueError, match="ambiguous actions"):
                store.record_workflow_prerequisite(
                    lease, replace(claim, status="supported"),
                )
            assert store.request_usage() == (3, 4)
            kinds = [event["event_type"] for event in store.events()]
            assert kinds.count("WORKFLOW_CAPTURE_RECORDED") == 4
            assert kinds.count("WORKFLOW_PREREQUISITE_RECORDED") == 1
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_migration_preserves_pre_occurrence_workflow_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"workflow_legacy_{uuid4().hex}"
    files = storage_module._migration_files()
    try:
        with monkeypatch.context() as scoped:
            scoped.setattr(
                storage_module, "_migration_files",
                lambda: [file for file in files if int(file.name[:3]) <= 5],
            )
            migrate(dsn, schema)

        engagement_id = str(uuid4())
        base = "http://127.0.0.1:12345"
        policy = EngagementPolicy(
            engagement_id=engagement_id, allowed_origins=(base,),
            allowed_personas=("alice",), allowed_actions=("read",),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=1,
        )
        mission = MissionTicket(
            engagement_id=engagement_id, target_url=base + "/api/me",
            persona="alice", hypothesis="preserve one legacy observation",
            permitted_tools=("http_executor",), permitted_actions=("read",),
            expected_evidence=("raw HTTP",), success_criterion="captured response",
            stop_criterion="scope mismatch", request_budget=1,
            request_allowlist=(("GET", base + "/api/me"),),
        )
        store = PostgresStore(dsn, engagement_id, schema)
        assert store.admit_engagement(policy)
        assert store.admit_ticket(StoredTicket.from_mission(mission))
        legacy = CapturedExchange(
            evidence_hash="a" * 64, observed_at=datetime.now(timezone.utc),
            persona_id="alice", tenant_id="tenant-a", session_id="legacy-session",
            action_id="identity", method="GET", url=base + "/api/me",
            status_code=200, request_artifact_id="legacy-request",
            response_artifact_id="legacy-response", source="legacy-mapping",
        )
        payload = asdict(legacy)
        payload.pop("capture_id")
        payload["observed_at"] = legacy.observed_at.isoformat()
        with store._connection() as conn:
            conn.execute(
                """INSERT INTO workflow_captures(
                    engagement_id,evidence_hash,ticket_id,lease_id,payload,observed_at)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (engagement_id, legacy.evidence_hash, mission.ticket_id,
                 "legacy-lease", Jsonb(payload), legacy.observed_at),
            )

        migrate(dsn, schema)
        migrate(dsn, schema)
        with store._connection() as conn:
            saved = conn.execute(
                "SELECT capture_id,payload FROM workflow_captures WHERE evidence_hash=%s",
                (legacy.evidence_hash,),
            ).fetchone()
        assert saved is not None
        assert saved["payload"]["capture_id"] == str(saved["capture_id"])
        snapshot = store.load_workflow_mapper().snapshot()
        assert snapshot["capture_count"] == 1
        assert snapshot["actions"][0]["capture_ids"] == [str(saved["capture_id"])]
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_authoritative_transition_survives_reload_with_same_lease_artifacts(tmp_path: Path) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"transition_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("alice",),
                allowed_actions=("authenticate", "read", "create_canary", "submit_canary"),
                allowed_ip_networks=("127.0.0.1/32",), max_requests=8,
                max_concurrency=1, allow_mutations=True,
            )
            read_url = base + "/api/drafts/draft-1?nonce=restricted-query"
            mission = MissionTicket(
                engagement_id=engagement_id, target_url=read_url, persona="alice",
                hypothesis="observe one controlled draft state change",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
                expected_evidence=("identity", "before action after", "raw HTTP"),
                success_criterion="same owned object changes draft to submitted",
                stop_criterion="any control disagreement or missing after read",
                request_budget=8, resource_locks=("draft:draft-1",),
                persistent_action=True,
                request_allowlist=(
                    ("POST", base + "/login"), ("GET", base + "/api/me"),
                    ("POST", base + "/api/drafts"), ("GET", read_url),
                    ("POST", base + "/api/drafts/draft-1/submit"),
                ),
            )
            artifacts = SecureArtifactStore(tmp_path / "transition-artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            assert store.admit_ticket(StoredTicket.from_mission(mission))
            lease = asyncio.run(store.try_lease(mission.ticket_id, "transition-worker", 30))
            assert lease is not None

            def reserve(requested: MissionTicket, _method: str, _url: str, _action: str) -> None:
                assert requested == mission
                assert store.reserve_requests(lease, 1, uuid4().hex)

            def register(digest: str, size: int) -> None:
                store.record_artifact(
                    digest, size, "application/json", str(artifacts.objects / digest),
                    False, producer_lease=lease,
                )

            def persist(mapped: CapturedExchange) -> None:
                assert store.record_workflow_capture(lease, mapped)

            capture = AuthenticatedWorkflowCapture(
                policy, artifacts, reserve_request=reserve,
                record_artifact=register, record_capture=persist,
            )
            session = capture.open_session(
                mission, tenant_id="tenant-a", password=target.credentials.alice_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            try:
                created = capture.request(
                    session, method="POST", url=base + "/api/drafts",
                    action="create_canary", action_id="create_draft",
                    headers={"Content-Type": "application/json", "Idempotency-Key": "create-1"},
                    body=b'{"title":"canary-workflow"}',
                )
                assert created.raw.status == 201
                transition = capture.observe_state_transition(
                    session, object_id="draft-1", read_url=read_url,
                    mutation_method="POST", mutation_url=base + "/api/drafts/draft-1/submit",
                    mutation_action="submit_canary", mutation_action_id="submit_draft",
                    expected_before="draft", expected_after="submitted",
                    resource_lock="draft:draft-1",
                    mutation_headers={"Content-Type": "application/json", "Idempotency-Key": "submit-1"},
                    mutation_body=b"{}",
                )
            finally:
                capture.close_session(session)
            assert target.state.drafts["draft-1"]["status"] == "submitted"
            assert transition.action.mapped.state_after_artifact_id == transition.after.mapped.response_artifact_id
            snapshot = store.load_workflow_mapper(mission.ticket_id).snapshot()
            assert snapshot["capture_count"] == 6
            assert len(snapshot["state_transitions"]) == 1
            assert snapshot["state_transitions"][0]["status"] == "observed_readback"
            assert snapshot["state_transitions"][0]["from"] == "draft"
            assert snapshot["state_transitions"][0]["to"] == "submitted"
            assert all(row["claim_status"] == "observation_only" for row in snapshot["authorization_matrix"])
            assert "restricted-query" not in json.dumps(snapshot)
            assert target.credentials.alice_password not in json.dumps(snapshot)
            assert store.request_usage() == (6, 8)
            assert [event["event_type"] for event in store.events()].count("WORKFLOW_CAPTURE_RECORDED") == 6
            assert target.credentials.alice_password.encode() not in (
                artifacts.objects / transition.action.mapped.evidence_hash
            ).read_bytes()
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
