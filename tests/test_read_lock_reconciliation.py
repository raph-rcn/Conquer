"""Loopback-only account lock recovery; no public-target unlock is authorized here."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import FailureDisposition
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.mapping import WorkflowMapper
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.storage import PostgresStore, SessionFreshnessError, StoredTicket, migrate
from swarm_harness.workflow_capture import WorkflowRecorder


def _ticket(
    engagement_id: str, base: str, *, recovery: bool = False,
    replay_safe: bool = True,
) -> StoredTicket:
    login, identity = base + "/login", base + "/api/me"
    mission = MissionTicket(
        engagement_id=engagement_id,
        target_url=identity if recovery else base + "/api/credits",
        persona="bob", hypothesis="read authenticated local account state",
        permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
        expected_evidence=("login", "identity"),
        success_criterion="exact account read-back",
        stop_criterion="uncertain lease or failed identity read-back",
        request_budget=2 if recovery else 3,
        request_allowlist=(("POST", login), ("GET", identity)) if recovery else (
            ("POST", login), ("GET", identity), ("GET", base + "/api/credits"),
        ),
        resource_locks=() if recovery else ("account:bob", "object:credits:bob"),
    )
    return StoredTicket.from_mission(mission, replay_safe=replay_safe, max_attempts=1)


def test_fresh_local_identity_releases_only_replay_safe_account_lock(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration")
    schema = "read_reconcile_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
                allowed_methods=("GET", "POST"), authentication_urls=(base + "/login",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=15, max_concurrency=3,
            )
            artifacts = ArtifactStore(tmp_path / "artifacts")
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)

            source = _ticket(engagement_id, base)
            assert store.admit_ticket(source)
            old = asyncio.run(store.try_lease(source.id, "uncertain-reader", 20))
            assert old is not None
            assert asyncio.run(store.record_failure(
                old, FailureDisposition.INCOMPLETE, "LeaseLost",
            ))
            assert store.ticket_status(source.id) is TicketStatus.INCOMPLETE
            assert not store.resource_locks_available(("account:bob", "object:credits:bob"))

            recovery = _ticket(engagement_id, base, recovery=True)
            assert store.admit_ticket(recovery)
            fresh = asyncio.run(store.try_lease(recovery.id, "independent-reader", 20))
            assert fresh is not None
            with pytest.raises(SessionFreshnessError, match="captures"):
                store.reconcile_local_read_account_lock(
                    source.id, fresh, "a" * 64, "b" * 64,
                    tenant="tenant-b", base_url=base,
                )
            assert not store.resource_locks_available(("account:bob",))

            recorder = WorkflowRecorder(
                artifacts, WorkflowMapper(),
                record_artifact=lambda digest, size: store.record_artifact(
                    digest, size, "application/json", str(artifacts.root / digest),
                    False, producer_lease=fresh,
                ),
                record_capture=lambda capture: store.record_workflow_capture(fresh, capture),
            )
            client = HttpExecutor(
                PolicyEnforcer(policy),
                reserve_request=lambda _mission, _method, _url, _action:
                    store.reserve_requests(fresh, 1, str(uuid4())),
            )
            login = client.request(
                recovery.mission, method="POST", url=base + "/login",
                action="authenticate", headers={"Content-Type": "application/json"},
                body=json.dumps({
                    "username": "bob", "password": target.credentials.bob_password,
                }).encode(),
            )
            assert login.status == 200
            login_ref = recorder.record(
                login, persona_id="bob", tenant_id="tenant-b",
                session_id=fresh.lease_id, action_id="login", source="http_executor",
            ).evidence_hash
            token = json.loads(login.response_body)["access_token"]
            identity = client.request(
                recovery.mission, method="GET", url=base + "/api/me",
                action="read", headers={"Authorization": "Bearer " + token},
            )
            assert identity.status == 200
            identity_ref = recorder.record(
                identity, persona_id="bob", tenant_id="tenant-b",
                session_id=fresh.lease_id, action_id="identity", source="http_executor",
            ).evidence_hash

            with pytest.raises(SessionFreshnessError, match="out of order"):
                store.reconcile_local_read_account_lock(
                    source.id, fresh, identity_ref, login_ref,
                    tenant="tenant-b", base_url=base,
                )
            with pytest.raises(SessionFreshnessError, match="persona/tenant"):
                store.reconcile_local_read_account_lock(
                    source.id, fresh, login_ref, identity_ref,
                    tenant="wrong-tenant", base_url=base,
                )
            with pytest.raises(SessionFreshnessError, match="loopback"):
                store.reconcile_local_read_account_lock(
                    source.id, fresh, login_ref, identity_ref,
                    tenant="tenant-b", base_url="https://example.com",
                )
            assert not store.resource_locks_available(("account:bob",))
            assert store.reconcile_local_read_account_lock(
                source.id, fresh, login_ref, identity_ref,
                tenant="tenant-b", base_url=base,
            )
            assert store.ticket_status(source.id) is TicketStatus.INCOMPLETE
            assert store.resource_locks_available(("account:bob",))
            assert not store.resource_locks_available(("object:credits:bob",))
            reconciled = [event for event in store.events()
                          if event["event_type"] == "READ_ACCOUNT_LOCK_RECONCILED"]
            assert len(reconciled) == 1
            assert reconciled[0]["payload"]["recovery_lease_id"] == fresh.lease_id

            # A non-replayable source is fenced even when a prior fresh read
            # exists; identity alone cannot override its safety classification.
            unsafe = _ticket(engagement_id, base, replay_safe=False)
            unsafe = StoredTicket.from_mission(
                replace(unsafe.mission, resource_locks=("account:bob",)),
                replay_safe=False, max_attempts=1,
            )
            assert store.admit_ticket(unsafe)
            unsafe_lease = asyncio.run(store.try_lease(unsafe.id, "form-cookie-reader", 20))
            assert unsafe_lease is not None
            assert asyncio.run(store.record_failure(
                unsafe_lease, FailureDisposition.INCOMPLETE, "LeaseLost",
            ))
            with pytest.raises(SessionFreshnessError, match="non-replayable"):
                store.reconcile_local_read_account_lock(
                    unsafe.id, fresh, login_ref, identity_ref,
                    tenant="tenant-b", base_url=base,
                )
            assert not store.resource_locks_available(("account:bob",))
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_persistent_action_lock_cannot_use_read_reconciliation() -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration")
    schema = "read_reconcile_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("bob",),
                allowed_actions=("authenticate", "read", "claim"),
                allowed_methods=("GET", "POST"), authentication_urls=(base + "/login",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=15, max_concurrency=2, allow_mutations=True,
            )
            store = PostgresStore(dsn, engagement_id, schema)
            assert store.admit_engagement(policy)
            template = _ticket(engagement_id, base)
            mutation = StoredTicket.from_mission(
                replace(
                    template.mission,
                    target_url=base + "/api/credits/claim",
                    permitted_actions=("authenticate", "read", "claim"),
                    request_allowlist=(*template.mission.request_allowlist,
                                       ("POST", base + "/api/credits/claim")),
                    persistent_action=True,
                ), replay_safe=False, max_attempts=1,
            )
            assert store.admit_ticket(mutation)
            uncertain = asyncio.run(store.try_lease(mutation.id, "uncertain-mutator", 20))
            assert uncertain is not None
            assert asyncio.run(store.record_failure(
                uncertain, FailureDisposition.INCOMPLETE, "LeaseLost",
            ))
            recovery = _ticket(engagement_id, base, recovery=True)
            assert store.admit_ticket(recovery)
            fresh = asyncio.run(store.try_lease(recovery.id, "independent-reader", 20))
            assert fresh is not None
            with pytest.raises(SessionFreshnessError, match="read-only"):
                store.reconcile_local_read_account_lock(
                    mutation.id, fresh, "a" * 64, "b" * 64,
                    tenant="tenant-b", base_url=base,
                )
            assert store.ticket_status(mutation.id) is TicketStatus.INCOMPLETE
            assert not store.resource_locks_available(("account:bob",))
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
