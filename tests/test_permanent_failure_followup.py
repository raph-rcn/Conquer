"""A durable worker failure can unlock only independent observed work."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import hashlib
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import (
    DynamicCoordinator, FailureDisposition, Lease, RunState, WorkerResult, WorkerVerdict,
)
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


def _ticket(
    engagement_id: str, name: str, persona: str,
    *, prerequisite: str | None = None, locks: tuple[str, ...] = (),
) -> StoredTicket:
    url = f"http://127.0.0.1:12345/{name}"
    return StoredTicket.from_mission(MissionTicket(
        engagement_id=engagement_id, target_url=url, persona=persona,
        hypothesis=f"Observe authorized {name} route",
        permitted_tools=("http",), permitted_actions=("read",),
        expected_evidence=("raw_http",),
        success_criterion="captured response under this lease",
        stop_criterion="scope, budget or lease disagreement",
        request_budget=1, request_allowlist=(("GET", url),),
        prerequisites=(prerequisite,) if prerequisite else (),
        resource_locks=locks,
    ), max_attempts=1, replay_safe=True)


def _capture(store: PostgresStore, lease: Lease, directory: Path, label: str) -> str:
    raw = ("synthetic local response: " + label).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = directory / digest
    path.write_bytes(raw)
    store.record_artifact(
        digest, len(raw), "application/json", str(path), True,
        producer_lease=lease,
    )
    return digest


def test_permanent_failure_replans_only_disjoint_lease_routes(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL failure follow-up")
    schema = "failure_followup_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    store = PostgresStore(dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("owner", "peer_a", "peer_b"),
        allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=12, max_concurrency=2,
    )
    store.admit_engagement(policy)
    source = _ticket(engagement_id, "source", "owner")
    failed = _ticket(
        engagement_id, "first-read", "peer_a", prerequisite=source.id,
        locks=("account:peer_a", "object:first"),
    )
    independent = _ticket(
        engagement_id, "independent-read", "peer_b", prerequisite=source.id,
        locks=("account:peer_b", "object:second"),
    )
    same_account = _ticket(
        engagement_id, "same-account-read", "peer_a", prerequisite=source.id,
        locks=("account:peer_a", "object:third"),
    )
    attempts: list[tuple[str, int]] = []
    admitted_after_failure: list[str] = []
    failed_lease: Lease | None = None
    completed_lease: Lease | None = None
    try:
        assert store.admit_ticket(source)

        async def finish_source() -> str:
            lease = await store.try_lease(source.id, "observer", 10)
            assert lease is not None
            ref = _capture(store, lease, tmp_path, "source")
            await store.record_result(lease, WorkerResult(
                source.id, WorkerVerdict.OBSERVED, evidence_ids=(ref,),
            ))
            return ref

        source_ref = asyncio.run(finish_source())
        basis = {source.id: (source_ref,)}
        assert store.admit_evidence_derived_ticket(failed, basis)

        class Worker:
            async def execute(self, lease: Lease) -> WorkerResult:
                nonlocal failed_lease, completed_lease
                attempts.append((lease.ticket.id, lease.attempt))
                if lease.ticket.id == failed.id:
                    failed_lease = lease
                    raise OSError("synthetic pre-request worker loss")
                assert lease.ticket.id == independent.id
                completed_lease = lease
                ref = _capture(store, lease, tmp_path, "independent")
                return WorkerResult(
                    independent.id, WorkerVerdict.OBSERVED, evidence_ids=(ref,),
                )

        async def after_failure(lease: Lease, disposition: FailureDisposition) -> None:
            assert lease.ticket.id == failed.id
            assert disposition is FailureDisposition.INCOMPLETE
            assert store.ticket_status(failed.id) is TicketStatus.INCOMPLETE
            assert not store.resource_locks_available(failed.mission.resource_locks)
            for candidate in (same_account, independent):
                if store.resource_locks_available(candidate.mission.resource_locks):
                    assert store.admit_evidence_derived_ticket(candidate, basis)
                    admitted_after_failure.append(candidate.id)

        summary = asyncio.run(DynamicCoordinator(
            store, Worker(), owner="local-controller", max_workers=1,
            max_spend_usd=Decimal("0"), lease_seconds=10,
            on_committed_failure=after_failure,
        ).run_until_idle())
        assert summary.state is RunState.DRAINED  # queue drained; failed work remains incomplete
        assert summary.incomplete == 1
        assert attempts == [(failed.id, 1), (independent.id, 1)]
        assert admitted_after_failure == [independent.id]
        assert store.ticket_status(failed.id) is TicketStatus.INCOMPLETE
        assert store.ticket_status(independent.id) is TicketStatus.OBSERVED
        assert same_account.id not in store.list_ticket_ids()
        assert failed_lease is not None and completed_lease is not None
        assert asyncio.run(store.record_failure(
            failed_lease, FailureDisposition.INCOMPLETE,
            "OSError: synthetic pre-request worker loss",
        )) is False
        assert asyncio.run(store.record_failure(
            completed_lease, FailureDisposition.INCOMPLETE, "late failure",
        )) is False

        events = store.events()
        failure = next(item for item in events if item["ticket_id"] == failed.id
                       and item["event_type"] == "WORKER_FAILURE")
        admission = next(item for item in events if item["ticket_id"] == independent.id
                         and item["event_type"] == "TICKET_EVIDENCE_DERIVED")
        completed = next(item for item in events if item["ticket_id"] == independent.id
                         and item["event_type"] == "WORKER_RESULT")
        assert failure["payload"]["status"] == "INCOMPLETE"
        assert failure["event_id"] < admission["event_id"] < completed["event_id"]
        assert not any(item["ticket_id"] == same_account.id for item in events)
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            rows = conn.execute(
                "SELECT lock_key,quarantined FROM resource_leases WHERE ticket_id=%s",
                (failed.id,),
            ).fetchall()
            assert {row[0] for row in rows} == set(failed.mission.resource_locks)
            assert all(row[1] for row in rows)
            conn.execute(
                "UPDATE resource_leases SET expires_at=now()-interval '1 second' "
                "WHERE ticket_id=%s", (failed.id,),
            )
        assert not store.resource_locks_available(("account:peer_a",))
        assert store.resource_locks_available(("account:peer_b",))
        assert store.request_usage() == (0, policy.max_requests)
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
