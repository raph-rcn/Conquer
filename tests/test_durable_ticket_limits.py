"""Ticket and chain bounds survive coordinator restarts and concurrent admission."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg import sql
import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import (
    HelpRequest, SpecialistRegistration, WorkerResult, WorkerVerdict,
)
from swarm_harness.storage import (
    AdmissionLimitExceeded, PostgresStore, StoredTicket, migrate,
)


@pytest.fixture
def bounded_store():
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    schema = "ticket_bounds_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    store = PostgresStore(dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("tester",), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=30, max_tickets=4, max_ticket_depth=2,
    )
    store.admit_engagement(policy)
    try:
        yield store, policy
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def _ticket(store: PostgresStore, name: str,
            prerequisites: tuple[str, ...] = ()) -> StoredTicket:
    url = f"http://127.0.0.1:12345/{name}"
    return StoredTicket.from_mission(MissionTicket(
        engagement_id=store.engagement_id, target_url=url, persona="tester",
        hypothesis=f"Observe {name}", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="captured response", stop_criterion="scope or proof mismatch",
        request_budget=2, request_allowlist=(("GET", url),),
        prerequisites=prerequisites,
    ))


def _capture(store: PostgresStore, lease, directory: Path, label: str) -> str:
    raw = ("synthetic capture: " + label).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = directory / digest
    path.write_bytes(raw)
    store.record_artifact(digest, len(raw), "application/json", str(path), True,
                          producer_lease=lease)
    return digest


def test_durable_ticket_count_serializes_concurrent_admissions(bounded_store) -> None:
    store, policy = bounded_store
    # The policy is immutable; its durable cap is shared by independent store
    # instances and cannot be reset by a fresh coordinator invocation.
    for name in ("one", "two", "three"):
        assert store.admit_ticket(_ticket(store, name))
    barrier = Barrier(2)

    def admit(name: str) -> str:
        other = PostgresStore(store.dsn, store.engagement_id, store.schema)
        barrier.wait(timeout=5)
        try:
            other.admit_ticket(_ticket(other, name))
            return "admitted"
        except AdmissionLimitExceeded:
            return "bounded"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(admit, ("four", "five")))
    assert sorted(outcomes) == ["admitted", "bounded"]
    assert len(store.list_ticket_ids()) == policy.max_tickets
    with pytest.raises(AdmissionLimitExceeded, match="ticket cap"):
        store.admit_ticket(_ticket(store, "six"))
    assert not store.admit_engagement(replace(policy))


def test_depth_limit_declines_child_without_losing_observed_parent(
    bounded_store, tmp_path: Path,
) -> None:
    store, _policy = bounded_store
    root = _ticket(store, "root")
    child = _ticket(store, "child", (root.id,))
    grandchild = _ticket(store, "grandchild", (child.id,))
    too_deep = _ticket(store, "too-deep", (grandchild.id,))
    for item in (root, child, grandchild):
        assert store.admit_ticket(item)
    with pytest.raises(AdmissionLimitExceeded, match="depth cap"):
        store.admit_ticket(too_deep)

    async def run() -> None:
        for item in (root, child):
            lease = await store.try_lease(item.id, "mapper", 10)
            assert lease is not None
            ref = _capture(store, lease, tmp_path, item.id)
            await store.record_result(lease, WorkerResult(
                item.id, WorkerVerdict.OBSERVED, evidence_ids=(ref,),
            ))
        lease = await store.try_lease(grandchild.id, "mapper", 10)
        assert lease is not None
        ref = _capture(store, lease, tmp_path, grandchild.id)
        await store.record_result(lease, WorkerResult(
            grandchild.id, WorkerVerdict.OBSERVED, evidence_ids=(ref,),
            new_tickets=(too_deep,),
        ))

    asyncio.run(run())
    assert store.ticket_status(grandchild.id) is TicketStatus.OBSERVED
    assert too_deep.id not in store.list_ticket_ids()
    declined = [event for event in store.events()
                if event["event_type"] == "TICKET_ADMISSION_DECLINED"]
    assert declined[-1]["payload"]["proposed_ticket_id"] == too_deep.id
    assert "depth cap" in declined[-1]["payload"]["reason"]


def test_ticket_count_limit_declines_fanout_but_commits_source(
    bounded_store, tmp_path: Path,
) -> None:
    store, policy = bounded_store
    source = _ticket(store, "source")
    fillers = tuple(_ticket(store, f"filler-{i}") for i in range(policy.max_tickets - 1))
    for item in (source, *fillers):
        store.admit_ticket(item)
    child = _ticket(store, "child", (source.id,))

    async def run() -> None:
        lease = await store.try_lease(source.id, "mapper", 10)
        assert lease is not None
        ref = _capture(store, lease, tmp_path, "source")
        await store.record_result(lease, WorkerResult(
            source.id, WorkerVerdict.OBSERVED, evidence_ids=(ref,),
            new_tickets=(child,),
        ))

    asyncio.run(run())
    assert store.ticket_status(source.id) is TicketStatus.OBSERVED
    assert child.id not in store.list_ticket_ids()
    assert any(event["event_type"] == "TICKET_ADMISSION_DECLINED"
               and event["payload"]["proposed_ticket_id"] == child.id
               and "ticket cap" in event["payload"]["reason"]
               for event in store.events())


def test_ticket_count_limit_declines_specialist_but_commits_source(
    bounded_store, tmp_path: Path,
) -> None:
    store, policy = bounded_store

    class ReadbackWorker:
        async def execute(self, lease):
            return WorkerResult(lease.ticket.id, WorkerVerdict.BLOCKED)

    registration = SpecialistRegistration("readback_v1", ReadbackWorker(), request_budget=2)
    specialist_store = PostgresStore(
        store.dsn, store.engagement_id, store.schema,
        specialists={registration.key: registration},
    )
    source_mission = replace(_ticket(store, "source").mission, permitted_tools=("http",))
    source = StoredTicket.from_mission(source_mission)
    assert store.admit_ticket(source)
    for i in range(policy.max_tickets - 1):
        assert store.admit_ticket(_ticket(store, f"filler-{i}"))

    async def run() -> None:
        lease = await specialist_store.try_lease(source.id, "mapper", 10)
        assert lease is not None
        ref = _capture(store, lease, tmp_path, "specialist-source")
        await specialist_store.record_result(lease, WorkerResult(
            source.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(source.id, registration.key, "Review read boundary", (ref,)),),
        ))

    asyncio.run(run())
    assert store.ticket_status(source.id) is TicketStatus.BLOCKED
    assert len(store.list_ticket_ids()) == policy.max_tickets
    assert any(event["event_type"] == "HELP_REQUEST_DECLINED"
               and event["payload"]["specialist_key"] == registration.key
               and "ticket cap" in event["payload"]["reason"]
               for event in store.events())


def test_convergent_prerequisite_dag_has_bounded_depth_traversal() -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    schema = "ticket_dag_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    # A regression to UNION ALL would enumerate the same ancestor along
    # millions of paths in the last layer. Keep a database-side time limit
    # so the test fails promptly if admission becomes path-exponential.
    timed_dsn = make_conninfo(dsn, options="-c statement_timeout=5000")
    store = PostgresStore(timed_dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("tester",), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=200, max_tickets=100, max_ticket_depth=7,
    )
    try:
        assert store.admit_engagement(policy)
        previous: tuple[str, ...] = ()
        for layer in range(8):
            current = tuple(_ticket(store, f"layer-{layer}-{index}", previous)
                            for index in range(8))
            assert all(store.admit_ticket(item) for item in current)
            previous = tuple(item.id for item in current)
        assert len(store.list_ticket_ids()) == 64
        with pytest.raises(AdmissionLimitExceeded, match="depth cap"):
            store.admit_ticket(_ticket(store, "layer-8", previous))
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize("field,value", (
    ("max_tickets", 0), ("max_tickets", True), ("max_tickets", 100_001),
    ("max_ticket_depth", 0), ("max_ticket_depth", True),
    ("max_ticket_depth", 65),
))
def test_invalid_durable_ticket_limits_are_rejected(field: str, value: object) -> None:
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("tester",), allowed_actions=("read",),
    )
    with pytest.raises(ValueError, match="durable ticket"):
        replace(policy, **{field: value})
