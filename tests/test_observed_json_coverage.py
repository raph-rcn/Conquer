"""An admitted read is not coverage until its durable test outcome exists."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.authz_assessment import ProtectedAccessExpectation
from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.observed_json_path import (
    ObservedJsonPathController, RouteDecision, RouteDisposition,
)
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


@pytest.mark.parametrize("verdict,status", [
    (WorkerVerdict.BLOCKED, TicketStatus.BLOCKED),
    (WorkerVerdict.INCOMPLETE, TicketStatus.INCOMPLETE),
])
def test_admitted_but_unproved_read_remains_untested(
    monkeypatch: pytest.MonkeyPatch, verdict: WorkerVerdict, status: TicketStatus,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "observed_coverage_" + uuid4().hex
    migrate(dsn, schema)
    try:
        base = "http://127.0.0.1:8765"
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(base,),
            allowed_personas=("owner", "peer"), allowed_actions=("read",),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=5,
            max_concurrency=1, allow_mutations=False,
            ends_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        plan = AuthPlan(
            base + "/session", base + "/api/me",
            {"owner": "tenant-owner", "peer": "tenant-peer"},
            lambda _persona: "synthetic-password",
        )
        store = PostgresStore(dsn, policy.engagement_id, schema)
        assert store.admit_engagement(policy)
        url = base + "/api/resource"
        ticket = StoredTicket.from_mission(MissionTicket(
            engagement_id=policy.engagement_id, target_url=url, persona="peer",
            hypothesis="Test an observed owner-only read", permitted_tools=("proxied_http",),
            permitted_actions=("read",), expected_evidence=("raw_http",),
            success_criterion="exact owner value with controls",
            stop_criterion="block on missing session", request_budget=1,
            request_allowlist=(("GET", url),),
        ))
        assert store.admit_ticket(ticket)
        lease = asyncio.run(store.try_lease(ticket.id, "synthetic-worker", 30))
        assert lease is not None
        asyncio.run(store.record_result(lease, WorkerResult(ticket.id, verdict, ())))
        assert store.ticket_status(ticket.id) is status

        controller = ObservedJsonPathController(
            store, policy, plan, SimpleNamespace(get=lambda _digest: b""),
            lambda _digest: "unused", lambda _lease: None,
            ProtectedAccessExpectation("synthetic owner-only contract"),
            owner_persona="owner", owner_tenant="tenant-owner",
            peer_persona="peer", peer_tenant="tenant-peer", max_routes=1,
        )
        descriptor = SimpleNamespace(
            candidate_href_relation="export_href", protected_kind="private_export",
        )
        monkeypatch.setattr(controller, "admit_routes", lambda _ids: (
            (RouteDecision("owner-object", url, RouteDisposition.ADMITTED,
                           "accepted source", ticket.id),),
            {ticket.id: descriptor}, 1,
        ))
        outcome = asyncio.run(controller.run(("accepted-source",)))
        assert outcome.decisions[0].disposition is RouteDisposition.ADMITTED
        assert outcome.untested_descriptor_count == 1
        assert outcome.followups == ()
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
