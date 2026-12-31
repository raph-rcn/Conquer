"""Durable, lease-bound cookie workflow on a disposable two-persona target."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.brokered_http import BrokeredHttpAdapter
from swarm_harness.client_target import start_browser_target
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.mapping import WorkflowMapper
from swarm_harness.policy import PolicyBlocked
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket, migrate
from swarm_harness.workflow_capture import WorkflowRecorder
from swarm_harness.workflow_mapping_session import AuthenticatedWorkflowCapture


def _references(capture: AuthenticatedWorkflowCapture) -> tuple[str, ...]:
    return tuple(
        evidence
        for action in capture.snapshot()["actions"]
        for evidence in action["evidence_hashes"]
    )


def test_cookie_csrf_workflow_has_durable_persona_provenance_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    # Keep the fixture's HTTP Date stable so a repeated identity exchange has
    # byte-identical raw evidence across two leases. Its observation IDs must
    # still remain distinct.
    monkeypatch.setattr(
        BaseHTTPRequestHandler, "date_time_string",
        lambda _self, _timestamp=None: "Wed, 01 Jan 2025 00:00:00 GMT",
    )
    schema = f"cookie_workflow_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_browser_target() as target:
            target.state.require_csrf_for_messages = True
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("alice", "bob"),
                allowed_actions=("authenticate", "read", "send_message", "cleanup"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=9, max_concurrency=2, allow_mutations=True,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)

            def mission(persona: str) -> MissionTicket:
                allowlist = [
                    ("POST", base + "/login"), ("GET", base + "/api/me"),
                ]
                if persona == "bob":
                    allowlist.append(("POST", base + "/api/messages"))
                else:
                    allowlist.append(("GET", base + "/inbox/safe"))
                return MissionTicket(
                    engagement_id=engagement_id, target_url=base + "/api/me",
                    persona=persona, hypothesis="map the controlled cookie message workflow",
                    permitted_tools=("proxied_http",),
                    permitted_actions=("authenticate", "read", "send_message")
                    if persona == "bob" else ("authenticate", "read"),
                    expected_evidence=("login", "identity", "message exchange", "inbox effect"),
                    success_criterion="observed persona-bound traffic and exact cleanup read-back",
                    stop_criterion="identity, scope, CSRF, or artifact disagreement",
                    request_budget=3 if persona == "bob" else 4,
                    request_allowlist=tuple(allowlist),
                    resource_locks=(f"account:{persona}",),
                    persistent_action=persona == "bob",
                )

            alice_mission, bob_mission = mission("alice"), mission("bob")
            assert store.admit_ticket(StoredTicket.from_mission(alice_mission))
            assert store.admit_ticket(StoredTicket.from_mission(
                bob_mission, replay_safe=False,
            ))
            alice_lease = asyncio.run(store.try_lease(alice_mission.ticket_id, "alice-map", 30))
            bob_lease = asyncio.run(store.try_lease(bob_mission.ticket_id, "bob-map", 30))
            assert alice_lease is not None and bob_lease is not None

            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST", "DELETE"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def bind(mission: MissionTicket, lease):
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=30),
                        lease_id=lease.lease_id,
                    )

                    def reserve(requested: MissionTicket, _method: str, _url: str,
                                _action: str) -> None:
                        assert requested == mission
                        assert store.reserve_requests(lease, 1, uuid4().hex)

                    def register(digest: str, size: int) -> None:
                        store.record_artifact(
                            digest, size, "application/json",
                            str(artifacts.objects / digest), False, producer_lease=lease,
                        )

                    def factory(enforcer, reserve_request, auth_guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve_request,
                            grant_for_ticket=lambda requested: grant if requested == mission else "",
                            auth_guard=auth_guard,
                        )

                    return reserve, register, factory, grant

                alice_reserve, alice_register, alice_factory, alice_grant = bind(
                    alice_mission, alice_lease,
                )
                bob_reserve, bob_register, bob_factory, bob_grant = bind(
                    bob_mission, bob_lease,
                )
                alice_capture = AuthenticatedWorkflowCapture(
                    policy, artifacts, reserve_request=alice_reserve,
                    record_artifact=alice_register, executor_factory=alice_factory,
                )
                bob_capture = AuthenticatedWorkflowCapture(
                    policy, artifacts, reserve_request=bob_reserve,
                    record_artifact=bob_register, executor_factory=bob_factory,
                )
                alice_capture.recorder.record_capture = lambda row: store.record_workflow_capture(
                    alice_lease, row,
                )
                bob_capture.recorder.record_capture = lambda row: store.record_workflow_capture(
                    bob_lease, row,
                )

                alice = alice_capture.open_cookie_fixture_session(
                    alice_mission, tenant_id="tenant-a", password=target.credentials.alice_password,
                    login_url=base + "/login", identity_url=base + "/api/me",
                )
                bob = bob_capture.open_cookie_fixture_session(
                    bob_mission, tenant_id="tenant-b", password=target.credentials.bob_password,
                    login_url=base + "/login", identity_url=base + "/api/me",
                )
                try:
                    before = store.request_usage()[0]
                    with pytest.raises(PolicyBlocked, match="Request is not permitted"):
                        bob_capture.request(
                            bob, method="GET", url=base + "/inbox/safe",
                            action="read", action_id="blocked_route",
                        )
                    assert store.request_usage()[0] == before
                    assert proxy.request_count == before

                    sent = bob_capture.request(
                        bob, method="POST", url=base + "/api/messages",
                        action="send_message", action_id="send_controlled_message",
                        headers={"Content-Type": "application/json"},
                        body=json.dumps({"recipient": "alice", "body": "durable cookie marker"}).encode(),
                    )
                    assert sent.raw.status == 201
                    message_id = json.loads(sent.raw.response_body)["id"]
                    assert target.state.messages[message_id]["body"] == "durable cookie marker"
                    inbox_before = alice_capture.request(
                        alice, method="GET", url=base + "/inbox/safe",
                        action="read", action_id="inbox_before_cleanup",
                    )
                    assert inbox_before.raw.status == 200
                    assert b"durable cookie marker" in inbox_before.raw.response_body
                    assert store.request_usage()[0] == 6
                    assert proxy.request_count == 6

                    # The exact cleanup route is known only after the POST result.
                    asyncio.run(store.record_result(
                        bob_lease, WorkerResult(bob_mission.ticket_id,
                                                WorkerVerdict.OBSERVED, _references(bob_capture)),
                    ))
                    proxy.revoke_grant(bob_grant)
                    cleanup_url = base + "/api/messages/" + message_id
                    cleanup_identity_url = base + "/api/me"
                    cleanup_mission = MissionTicket(
                        engagement_id=engagement_id, target_url=cleanup_url,
                        persona="bob", hypothesis="remove the controlled fixture message",
                        permitted_tools=("proxied_http",),
                        permitted_actions=("read", "cleanup"),
                        expected_evidence=("cookie identity", "exact delete"),
                        success_criterion="delete the exact controlled message ID",
                        stop_criterion="identity, route or cleanup disagreement",
                        request_budget=2,
                        request_allowlist=(("GET", cleanup_identity_url),
                                           ("DELETE", cleanup_url)),
                        prerequisites=(bob_mission.ticket_id,),
                        resource_locks=("account:bob", f"message:{message_id}"),
                        persistent_action=True,
                    )
                    assert store.admit_ticket(StoredTicket.from_mission(
                        cleanup_mission, replay_safe=False,
                    ))
                    cleanup_lease = asyncio.run(store.try_lease(
                        cleanup_mission.ticket_id, "bob-cleanup", 30,
                    ))
                    assert cleanup_lease is not None
                    cleanup_reserve, cleanup_register, cleanup_factory, cleanup_grant = bind(
                        cleanup_mission, cleanup_lease,
                    )
                    cleanup_mapper = WorkflowMapper()
                    cleanup_recorder = WorkflowRecorder(
                        artifacts, cleanup_mapper, cleanup_register,
                        lambda row: store.record_workflow_capture(cleanup_lease, row),
                    )
                    cleanup_adapter = BrokeredHttpAdapter(
                        policy, reserve_request=cleanup_reserve,
                        executor_factory=cleanup_factory,
                    )
                    login_exchange = None
                    for ref in _references(bob_capture):
                        exchange = json.loads(artifacts.get(ref))
                        if exchange["url"] == base + "/login":
                            login_exchange = exchange
                            break
                    assert login_exchange is not None
                    cookie = next(
                        value for name, value in login_exchange["response_headers"]
                        if name.lower() == "set-cookie"
                    ).split(";", 1)[0].split("=", 1)[1]
                    # CSRF is broker-owned; recover it from the encrypted login capture.
                    csrf = json.loads(base64.b64decode(
                        login_exchange["response_body_b64"], validate=True,
                    ))["csrf_token"]
                    adopted = cleanup_adapter.adopt_session(
                        cleanup_mission, session_id="cleanup-" + uuid4().hex,
                        expected_tenant="tenant-b", identity_url=cleanup_identity_url,
                        cookies={"session": cookie},
                        csrf_header="X-CSRF-Token", csrf_token=csrf,
                    )
                    cleanup_identity = cleanup_recorder.record(
                        adopted.identity_exchange, persona_id="bob", tenant_id="tenant-b",
                        session_id=adopted.key.session_id, action_id="cleanup_identity",
                        source="brokered_http",
                    )
                    initial_identity_hash = next(
                        action["evidence_hashes"][0]
                        for action in bob_capture.snapshot()["actions"]
                        if action["action_id"] == "identity_readback"
                    )
                    assert cleanup_identity.evidence_hash == initial_identity_hash
                    removed = cleanup_adapter.request(
                        adopted.key, cleanup_mission, method="DELETE", url=cleanup_url,
                        action="cleanup",
                    )
                    cleanup_effect = cleanup_recorder.record(
                        removed, persona_id="bob", tenant_id="tenant-b",
                        session_id=adopted.key.session_id, action_id="remove_controlled_message",
                        source="brokered_http",
                    )
                    assert removed.status == 200
                    assert json.loads(removed.response_body) == {"deleted": message_id}
                    assert message_id not in target.state.messages
                    cleanup_adapter.close_session(adopted.key)
                    asyncio.run(store.record_result(
                        cleanup_lease, WorkerResult(cleanup_mission.ticket_id,
                                                    WorkerVerdict.OBSERVED,
                                                    (cleanup_identity.evidence_hash,
                                                     cleanup_effect.evidence_hash)),
                    ))
                    proxy.revoke_grant(cleanup_grant)

                    inbox_after = alice_capture.request(
                        alice, method="GET", url=base + "/inbox/safe",
                        action="read", action_id="inbox_after_cleanup",
                    )
                    assert inbox_after.raw.status == 200
                    assert b"durable cookie marker" not in inbox_after.raw.response_body
                    assert store.request_usage() == (9, 9)
                    assert proxy.request_count == 9
                    asyncio.run(store.record_result(
                        alice_lease, WorkerResult(alice_mission.ticket_id,
                                                  WorkerVerdict.OBSERVED,
                                                  _references(alice_capture)),
                    ))
                    proxy.revoke_grant(alice_grant)
                finally:
                    bob_capture.close_session(bob)
                    alice_capture.close_session(alice)

            reloaded = store.load_workflow_mapper()
            snapshot = reloaded.snapshot()
            assert snapshot["capture_count"] == 9
            assert {row["persona_id"] for row in snapshot["actions"]} == {"alice", "bob"}
            assert not snapshot["prerequisites"]
            assert not snapshot["state_transitions"]  # Captured order is not state proof.
            assert all(row["status"] == "observed_request_response"
                       for row in snapshot["actions"])
            assert target.credentials.bob_password not in json.dumps(snapshot)
            assert target.credentials.bob_password.encode() not in (
                artifacts.objects / next(iter(_references(bob_capture)))
            ).read_bytes()
            with store._connection() as conn:
                capture_rows = conn.execute(
                    "SELECT capture_id,evidence_hash,ticket_id,lease_id,payload "
                    "FROM workflow_captures"
                ).fetchall()
                assert len(capture_rows) == 9
                same_raw = [row for row in capture_rows
                            if row["evidence_hash"] == initial_identity_hash]
                assert len(same_raw) == 2
                assert len({row["capture_id"] for row in same_raw}) == 2
                assert {row["ticket_id"] for row in same_raw} == {
                    bob_mission.ticket_id, cleanup_mission.ticket_id,
                }
                assert {row["ticket_id"] for row in capture_rows} == {
                    alice_mission.ticket_id, bob_mission.ticket_id, cleanup_mission.ticket_id,
                }
                assert all(row["lease_id"] for row in capture_rows)
                assert all("csrf_token" not in json.dumps(row["payload"])
                           for row in capture_rows)
                assert conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"] == 0
            assert all(message["id"] != message_id for message in target.state.messages.values())
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
