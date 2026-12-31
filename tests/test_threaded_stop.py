"""Operator stop fences a still-running threaded worker after a local mutation."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import json
import os
from threading import Event
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import DynamicCoordinator, Lease, RunState, WorkerResult, WorkerVerdict
from swarm_harness.http_executor import CapturedExchange, HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.storage import PostgresStore, StaleLeaseError, StoredTicket, migrate


class _ThreadedCreditWorker:
    def __init__(
        self, store: PostgresStore, policy: EngagementPolicy, mission: MissionTicket,
        base: str, password: str,
    ) -> None:
        self.store = store
        self.policy = policy
        self.mission = mission
        self.base = base
        self.password = password
        self.after_claim = Event()
        self.release = Event()
        self.finished = Event()
        self.late_exchange: CapturedExchange | None = None
        self.late_error: Exception | None = None
        self.thread_error: Exception | None = None

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        def reserve(ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            assert ticket == self.mission
            assert self.store.reserve_requests(lease, 1, str(uuid4()))

        client = HttpExecutor(PolicyEnforcer(self.policy), reserve_request=reserve)

        def send(
            method: str, path: str, action: str, *, token: str | None = None,
            payload: dict[str, object] | None = None,
        ) -> CapturedExchange:
            headers = {"Content-Type": "application/json"} if payload else {}
            if token:
                headers["Authorization"] = "Bearer " + token
            return client.request(
                self.mission, method=method, url=self.base + path, action=action,
                headers=headers, body=json.dumps(payload).encode() if payload else b"",
            )

        try:
            login = send("POST", "/login", "authenticate", payload={
                "username": "bob", "password": self.password,
            })
            assert login.status == 200
            token = json.loads(login.response_body)["access_token"]
            identity = send("GET", "/api/me", "read", token=token)
            assert identity.status == 200
            assert json.loads(identity.response_body) == {"user": "bob", "tenant": "tenant-b"}
            claim = send("POST", "/api/credits/claim", "claim", token=token, payload={
                "code": "WELCOME25", "request_key": "threaded-stop-control",
            })
            assert claim.status == 201
            assert json.loads(claim.response_body)["credited"] == 25
            self.after_claim.set()
            if not self.release.wait(5):
                raise TimeoutError("test did not release the threaded worker")
            try:
                self.late_exchange = send(
                    "GET", "/api/credits?stage=after", "read", token=token,
                )
            except Exception as exc:
                self.late_error = exc
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.INCOMPLETE,
                detail="thread returned after controller stop",
            )
        except Exception as exc:
            self.thread_error = exc
            raise
        finally:
            self.finished.set()


def test_operator_stop_fences_thread_after_mutation_and_quarantines_lock() -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "threadstop_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("bob",),
                allowed_actions=("authenticate", "read", "claim"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=6, max_concurrency=1, allow_mutations=True,
            )
            mission = MissionTicket(
                engagement_id=engagement_id,
                target_url=base + "/api/credits/claim", persona="bob",
                hypothesis="observe cancellation after a controlled credit mutation",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read", "claim"),
                expected_evidence=("identity", "credit change"),
                success_criterion="one 25-credit effect is observed before operator stop",
                stop_criterion="no later request after operator stop",
                request_budget=4,
                request_allowlist=(
                    ("POST", base + "/login"),
                    ("GET", base + "/api/me"),
                    ("POST", base + "/api/credits/claim"),
                    ("GET", base + "/api/credits?stage=after"),
                ),
                resource_locks=("credit:bob",), persistent_action=True,
            )
            store = PostgresStore(dsn, engagement_id, schema)
            assert store.admit_engagement(policy)
            assert store.admit_ticket(StoredTicket.from_mission(
                mission, timeout_seconds=6, max_attempts=2, replay_safe=False,
            ))
            worker = _ThreadedCreditWorker(
                store, policy, mission, base, target.credentials.bob_password,
            )

            async def run_and_stop() -> object:
                coordinator = DynamicCoordinator(
                    store, worker, "controller", 1, Decimal("1"),
                    lease_seconds=5, heartbeat_interval_seconds=0.1,
                    stop_check_interval_seconds=0.05, deadline_seconds=8,
                )
                task = asyncio.create_task(coordinator.run_until_idle())
                try:
                    assert await asyncio.to_thread(worker.after_claim.wait, 5)
                    assert not worker.finished.is_set()
                    store.stop("operator stop during threaded worker")
                    summary = await asyncio.wait_for(task, 5)
                    assert not worker.finished.is_set()
                    return summary
                finally:
                    worker.release.set()
                    assert await asyncio.to_thread(worker.finished.wait, 5)

            summary = asyncio.run(run_and_stop())
            assert summary.state is RunState.STOPPED
            assert summary.incomplete == 1 and summary.processed == 0
            assert store.ticket_status(mission.ticket_id) is TicketStatus.INCOMPLETE
            assert store.request_usage() == (3, 6)
            assert worker.thread_error is None
            assert worker.late_exchange is None
            assert isinstance(worker.late_error, StaleLeaseError)
            assert target.state.credit_state(target.state.users["bob"])["balance"] == 25
            assert asyncio.run(store.try_lease(mission.ticket_id, "later", 5)) is None
            with store._connection() as conn:
                lock = conn.execute(
                    "SELECT quarantined,quarantine_reason FROM resource_leases "
                    "WHERE ticket_id=%s", (mission.ticket_id,),
                ).fetchone()
                candidates = conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"]
            assert lock is not None and lock["quarantined"]
            assert "CancelledError" in lock["quarantine_reason"] or "LeaseLost" in lock["quarantine_reason"]
            assert candidates == 0
            assert any(
                event["event_type"] == "WORKER_FAILURE"
                and event["ticket_id"] == mission.ticket_id
                and event["payload"]["status"] == "INCOMPLETE"
                for event in store.events()
            )
            status, reset = target.state.reset_credit("bob")
            assert status == 200 and reset["previous_balance"] == 25
            assert target.state.credit_state(target.state.users["bob"])["balance"] == 0
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
