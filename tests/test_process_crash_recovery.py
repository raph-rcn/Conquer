"""A real process death after a local mutation, and safe pre-request recovery.

Run with TEST_DATABASE_URL against a disposable PostgreSQL database. The target
remains alive in the parent process while the worker exits without committing a
result. No external target or production crash recovery is claimed.
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
from pathlib import Path
import time
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.http_executor import CapturedExchange, HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


def _crash_worker(
    dsn: str, schema: str, policy: EngagementPolicy, mission: MissionTicket,
    base: str, password: str | None, *, before_request: bool,
) -> None:
    """The only success exits are deliberate hard process deaths."""

    store = PostgresStore(dsn, policy.engagement_id, schema)
    lease = asyncio.run(store.try_lease(mission.ticket_id, "crash-worker", 0.8))
    if lease is None:
        os._exit(70)
    if before_request:
        os._exit(78)
    assert password is not None

    def reserve(ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
        if ticket != mission:
            raise ValueError("worker used another mission")
        store.reserve_requests(lease, 1, str(uuid4()))

    client = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve)

    def send(method: str, path: str, action: str, *, token: str | None = None,
             payload: dict[str, object] | None = None) -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if payload else {}
        if token:
            headers["Authorization"] = "Bearer " + token
        return client.request(
            mission, method=method, url=base + path, action=action,
            headers=headers, body=json.dumps(payload).encode() if payload else b"",
        )

    login = send("POST", "/login", "authenticate", payload={
        "username": "bob", "password": password,
    })
    assert login.status == 200
    token = json.loads(login.response_body)["access_token"]
    identity = send("GET", "/api/me", "read", token=token)
    assert identity.status == 200
    assert json.loads(identity.response_body) == {"user": "bob", "tenant": "tenant-b"}
    before = send("GET", "/api/credits?stage=before", "read", token=token)
    assert json.loads(before.response_body)["balance"] == 0
    claim = send("POST", "/api/credits/claim", "claim", token=token, payload={
        "code": "WELCOME25", "request_key": "process-crash-control",
    })
    assert claim.status == 201
    assert json.loads(claim.response_body)["credited"] == 25
    after = send("GET", "/api/credits?stage=after", "read", token=token)
    assert json.loads(after.response_body)["balance"] == 25
    # The target has changed, but neither a result nor a proof artifact has
    # been committed. A later controller must treat this effect as uncertain.
    os._exit(79)


def _wait_for_reap(store: PostgresStore, ticket_id: str, status: TicketStatus) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        asyncio.run(store.list_ready())  # Reaps expired leases transactionally.
        if store.ticket_status(ticket_id) is status:
            return
        time.sleep(0.05)
    raise AssertionError(f"expired ticket did not reach {status}")


def _spawn_crash(
    dsn: str, schema: str, policy: EngagementPolicy, mission: MissionTicket,
    base: str, password: str | None, *, before_request: bool, expected_exit: int,
) -> None:
    process = multiprocessing.get_context("spawn").Process(
        target=_crash_worker,
        args=(dsn, schema, policy, mission, base, password),
        kwargs={"before_request": before_request},
    )
    process.start()
    process.join(timeout=10)
    if process.is_alive():
        process.kill()
        process.join(timeout=2)
        raise AssertionError("crash worker did not exit within the local test bound")
    assert process.exitcode == expected_exit


def test_process_death_fences_uncertain_mutation_but_retries_safe_read(
    tmp_path: Path,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"crash_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("bob", "unauthenticated"),
                allowed_actions=("authenticate", "read", "claim"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=12, max_concurrency=2, allow_mutations=True,
            )
            store = PostgresStore(dsn, engagement_id, schema)
            assert store.admit_engagement(policy)
            safe = MissionTicket(
                engagement_id=engagement_id, target_url=base + "/health",
                persona="unauthenticated", hypothesis="read-only pre-request crash control",
                permitted_tools=("http_executor",), permitted_actions=("read",),
                expected_evidence=("health exchange",),
                success_criterion="exact health response on safe retry",
                stop_criterion="request or lease disagreement", request_budget=1,
                request_allowlist=(("GET", base + "/health"),),
            )
            assert store.admit_ticket(StoredTicket.from_mission(safe, max_attempts=2))
            _spawn_crash(dsn, schema, policy, safe, base, None,
                         before_request=True, expected_exit=78)
            _wait_for_reap(store, safe.ticket_id, TicketStatus.READY)
            assert store.request_usage() == (0, 12)
            safe_retry = asyncio.run(store.try_lease(safe.ticket_id, "safe-retry", 5))
            assert safe_retry is not None and safe_retry.attempt == 2
            health = HttpExecutor(
                PolicyEnforcer(policy),
                reserve_request=lambda _t, _m, _u, _a: store.reserve_requests(
                    safe_retry, 1, str(uuid4()),
                ),
            ).request(safe, method="GET", url=base + "/health", action="read")
            assert health.status == 200 and json.loads(health.response_body) == {"status": "ok"}
            artifacts = ArtifactStore(tmp_path / "artifacts")
            raw = health.artifact_bytes()
            digest = artifacts.put(raw)
            assert store.record_artifact(
                digest, len(raw), "application/json", str(artifacts.root / digest),
                False, producer_lease=safe_retry,
            )
            asyncio.run(store.record_result(
                safe_retry, WorkerResult(safe.ticket_id, WorkerVerdict.OBSERVED, (digest,)),
            ))
            assert store.ticket_status(safe.ticket_id) is TicketStatus.OBSERVED

            mutation = MissionTicket(
                engagement_id=engagement_id, target_url=base + "/api/credits/claim",
                persona="bob", hypothesis="controlled one-time credit mutation crash",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read", "claim"),
                expected_evidence=("identity", "before and after credit state"),
                success_criterion="exact 0 to 25 credit state before result commit",
                stop_criterion="uncertain mutation cannot be retried",
                request_budget=5,
                request_allowlist=(
                    ("POST", base + "/login"),
                    ("GET", base + "/api/me"),
                    ("GET", base + "/api/credits?stage=before"),
                    ("POST", base + "/api/credits/claim"),
                    ("GET", base + "/api/credits?stage=after"),
                ),
                resource_locks=("credit:bob",), persistent_action=True,
            )
            competing = MissionTicket(
                engagement_id=engagement_id, target_url=base + "/api/credits",
                persona="bob", hypothesis="same-account work must wait for recovery",
                permitted_tools=("http_executor",), permitted_actions=("read",),
                expected_evidence=("credit state",),
                success_criterion="wait for a reconciled account lock",
                stop_criterion="quarantined lock", request_budget=1,
                request_allowlist=(("GET", base + "/api/credits"),),
                resource_locks=("credit:bob",),
            )
            assert store.admit_ticket(StoredTicket.from_mission(
                mutation, max_attempts=2, replay_safe=False,
            ))
            assert store.admit_ticket(StoredTicket.from_mission(competing))
            _spawn_crash(
                dsn, schema, policy, mutation, base, target.credentials.bob_password,
                before_request=False, expected_exit=79,
            )
            assert target.state.credit_state(target.state.users["bob"]) == {
                "user": "bob", "tenant": "tenant-b", "balance": 25,
                "promo_claimed": True,
            }
            _wait_for_reap(store, mutation.ticket_id, TicketStatus.INCOMPLETE)
            assert asyncio.run(store.try_lease(mutation.ticket_id, "automatic-retry", 5)) is None
            assert asyncio.run(store.try_lease(competing.ticket_id, "competing", 5)) is None
            assert store.ticket_status(competing.ticket_id) is TicketStatus.READY
            assert store.request_usage() == (6, 12)
            with store._connection() as conn:
                crashed = conn.execute(
                    "SELECT attempt,status FROM tickets WHERE ticket_id=%s", (mutation.ticket_id,),
                ).fetchone()
                lock = conn.execute(
                    "SELECT quarantined,quarantine_reason FROM resource_leases "
                    "WHERE ticket_id=%s", (mutation.ticket_id,),
                ).fetchone()
                candidate_count = conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"]
                verification_count = conn.execute("SELECT count(*) AS n FROM verification_runs").fetchone()["n"]
            assert crashed["attempt"] == 1 and crashed["status"] == "INCOMPLETE"
            assert lock["quarantined"] and "expired" in lock["quarantine_reason"]
            assert candidate_count == verification_count == 0
            assert not (tmp_path / "report.md").exists()

            # Manual fixture reconciliation is explicit and does not silently
            # release the quarantined lock or turn the crash into a finding.
            status, reset = target.state.reset_credit("bob")
            assert status == 200 and reset["previous_balance"] == 25
            assert target.state.credit_state(target.state.users["bob"])["balance"] == 0
            assert asyncio.run(store.try_lease(competing.ticket_id, "competing", 5)) is None
            events = store.events()
            assert sum(item["event_type"] == "LEASE_EXPIRED" for item in events) == 2
            assert any(item["event_type"] == "LEASE_EXPIRED"
                       and item["ticket_id"] == safe.ticket_id
                       and item["payload"]["status"] == "READY" for item in events)
            assert any(item["event_type"] == "LEASE_EXPIRED"
                       and item["ticket_id"] == mutation.ticket_id
                       and item["payload"]["status"] == "INCOMPLETE" for item in events)
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
