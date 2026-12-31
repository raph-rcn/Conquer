"""Behavioral tests for dispatch, retries, locks, and evidence gates."""

from __future__ import annotations

import asyncio
import sys
import time
import unittest
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.coordination import (  # noqa: E402
    DynamicCoordinator,
    FailureDisposition,
    HelpRequest,
    Lease,
    RunState,
    WorkerResult,
    WorkerVerdict,
)


@dataclass(frozen=True)
class Ticket:
    id: str
    priority: float = 1.0
    lock_keys: tuple[str, ...] = ()
    prerequisites: tuple[str, ...] = ()
    max_cost_usd: Decimal = Decimal("1")
    timeout_seconds: float = 1.0
    max_attempts: int = 1
    replay_safe: bool = False
    specialist_key: str | None = None


class FakeStore:
    """Models the atomic store contract, including durable dependency/lock checks."""

    def __init__(self, *tickets: Ticket) -> None:
        self.tickets = {ticket.id: ticket for ticket in tickets}
        self.states = {ticket.id: "READY" for ticket in tickets}
        self.attempts = {ticket.id: 0 for ticket in tickets}
        self.leases: dict[str, Lease] = {}
        self.failure_log: list[tuple[str, FailureDisposition, str]] = []
        self.results: dict[str, WorkerResult] = {}
        self.stop_reason: str | None = None
        self.heartbeat_calls = 0
        self.fail_heartbeat = False
        self.specialists = {}

    def specialist_worker(self, key: str):
        return self.specialists.get(key)

    async def list_ready(self) -> list[Ticket]:
        return [
            ticket
            for ticket in self.tickets.values()
            if self.states[ticket.id] == "READY"
            and all(self.states.get(dep) == "DONE" for dep in ticket.prerequisites)
        ]

    async def try_lease(
        self, ticket_id: str, owner: str, lease_seconds: float
    ) -> Lease | None:
        ticket = self.tickets[ticket_id]
        if self.states[ticket_id] != "READY":
            return None
        if any(self.states.get(dep) != "DONE" for dep in ticket.prerequisites):
            return None
        if any(set(lease.ticket.lock_keys) & set(ticket.lock_keys) for lease in self.leases.values()):
            return None
        self.attempts[ticket_id] += 1
        lease = Lease(
            ticket=ticket,
            lease_id=f"lease:{ticket_id}:{self.attempts[ticket_id]}",
            owner=owner,
            attempt=self.attempts[ticket_id],
            expires_at_monotonic=time.monotonic() + lease_seconds,
            idempotency_key=f"ticket:{ticket_id}",
        )
        self.states[ticket_id] = "LEASED"
        self.leases[ticket_id] = lease
        return lease

    async def record_result(self, lease: Lease, result: WorkerResult) -> None:
        if self.leases.get(lease.ticket.id) != lease:
            raise RuntimeError("stale lease")
        if not isinstance(result.verdict, WorkerVerdict):
            raise ValueError("worker may not verify itself")
        self.states[lease.ticket.id] = "DONE"
        self.results[lease.ticket.id] = result
        del self.leases[lease.ticket.id]
        for ticket in result.new_tickets:
            if ticket.id in self.tickets:
                raise ValueError("duplicate dynamic ticket")
            self.tickets[ticket.id] = ticket
            self.states[ticket.id] = "READY"
            self.attempts[ticket.id] = 0

    async def heartbeat(self, lease: Lease, lease_seconds: float) -> bool:
        self.heartbeat_calls += 1
        return not self.fail_heartbeat and self.leases.get(lease.ticket.id) == lease

    async def record_failure(
        self, lease: Lease, disposition: FailureDisposition, reason: str
    ) -> bool:
        if self.leases.get(lease.ticket.id) != lease:
            raise RuntimeError("stale lease")
        self.failure_log.append((lease.ticket.id, disposition, reason))
        self.states[lease.ticket.id] = (
            "READY" if disposition is FailureDisposition.RETRY else "INCOMPLETE"
        )
        del self.leases[lease.ticket.id]
        return True

    async def list_unfinished(self) -> list[str]:
        return sorted(ticket_id for ticket_id, state in self.states.items() if state != "DONE")

    async def stop_requested(self) -> str | None:
        return self.stop_reason


class RecordingWorker:
    def __init__(self) -> None:
        self.started: dict[str, float] = {}
        self.finished: dict[str, float] = {}
        self.running_by_lock: dict[str, int] = {}
        self.lock_collision = False
        self.max_concurrent = 0
        self.active = 0
        self.attempt_ids: list[tuple[str, int, str]] = []

    async def execute(self, lease: Lease) -> WorkerResult:
        self.started[lease.ticket.id] = time.monotonic()
        self.attempt_ids.append((lease.ticket.id, lease.attempt, lease.idempotency_key))
        self.active += 1
        self.max_concurrent = max(self.max_concurrent, self.active)
        for key in lease.ticket.lock_keys:
            self.running_by_lock[key] = self.running_by_lock.get(key, 0) + 1
            if self.running_by_lock[key] > 1:
                self.lock_collision = True
        await asyncio.sleep(0.03)
        for key in lease.ticket.lock_keys:
            self.running_by_lock[key] -= 1
        self.active -= 1
        self.finished[lease.ticket.id] = time.monotonic()
        return WorkerResult(
            ticket_id=lease.ticket.id,
            verdict=WorkerVerdict.TESTED_NEGATIVE,
            evidence_ids=(f"evidence:{lease.ticket.id}",),
            cost_usd=Decimal("0.1"),
        )


class CoordinationTests(unittest.TestCase):
    def test_controller_reacts_to_committed_observation_while_sibling_runs(self) -> None:
        store = FakeStore(Ticket("observation"), Ticket("long-discovery"))
        moments: dict[str, float] = {}

        class Worker:
            async def execute(self, lease: Lease) -> WorkerResult:
                moments[f"start:{lease.ticket.id}"] = time.monotonic()
                if lease.ticket.id == "long-discovery":
                    await asyncio.sleep(0.12)
                else:
                    await asyncio.sleep(0.01)
                moments[f"finish:{lease.ticket.id}"] = time.monotonic()
                return WorkerResult(
                    lease.ticket.id, WorkerVerdict.OBSERVED,
                    evidence_ids=(f"capture:{lease.ticket.id}",),
                )

        async def react(lease: Lease, result: WorkerResult) -> None:
            if lease.ticket.id != "observation":
                return
            self.assertIn("observation", store.results)
            self.assertEqual(store.results["observation"], result)
            store.tickets["derived-test"] = Ticket(
                "derived-test", prerequisites=("observation",),
            )
            store.states["derived-test"] = "READY"
            store.attempts["derived-test"] = 0

        summary = asyncio.run(DynamicCoordinator(
            store, Worker(), "controller", 2, Decimal("5"),
            stop_check_interval_seconds=0.005,
            on_committed_result=react,
        ).run_until_idle())
        self.assertEqual(summary.processed, 3)
        self.assertLess(moments["start:derived-test"], moments["finish:long-discovery"])

    def test_controller_decision_failure_cancels_parallel_work(self) -> None:
        store = FakeStore(Ticket("observation"), Ticket("sibling", timeout_seconds=5))
        sibling_started = asyncio.Event()
        sibling_cancelled = False

        class Worker:
            async def execute(self, lease: Lease) -> WorkerResult:
                nonlocal sibling_cancelled
                if lease.ticket.id == "sibling":
                    sibling_started.set()
                    try:
                        await asyncio.sleep(5)
                    except asyncio.CancelledError:
                        sibling_cancelled = True
                        raise
                else:
                    await sibling_started.wait()
                return WorkerResult(
                    lease.ticket.id, WorkerVerdict.OBSERVED,
                    evidence_ids=(f"capture:{lease.ticket.id}",),
                )

        async def reject_decision(lease: Lease, _result: WorkerResult) -> None:
            self.assertIn(lease.ticket.id, store.results)
            raise RuntimeError("controller cannot attest decision provenance")

        async def run() -> None:
            with self.assertRaisesRegex(RuntimeError, "cannot attest"):
                await asyncio.wait_for(DynamicCoordinator(
                    store, Worker(), "controller", 2, Decimal("5"),
                    stop_check_interval_seconds=0.005,
                    on_committed_result=reject_decision,
                ).run_until_idle(), 1)

        asyncio.run(run())
        self.assertTrue(sibling_cancelled)
        self.assertEqual(store.failure_log[0][0], "sibling")
        self.assertEqual(store.failure_log[0][1], FailureDisposition.INCOMPLETE)

    def test_planner_chain_has_fanout_and_per_run_processing_bounds(self) -> None:
        with self.assertRaisesRegex(ValueError, "at most eight child"):
            WorkerResult(
                "root", WorkerVerdict.PLANNED, evidence_ids=("source",),
                new_tickets=tuple(Ticket(f"child-{index}") for index in range(9)),
            )

        class PlanningWorker:
            async def execute(self, lease: Lease) -> WorkerResult:
                depth = int(lease.ticket.id.rsplit("-", 1)[1])
                return WorkerResult(
                    lease.ticket.id, WorkerVerdict.PLANNED, evidence_ids=(f"summary-{depth}",),
                    new_tickets=(Ticket(f"plan-{depth + 1}"),),
                )

        store = FakeStore(Ticket("plan-0"))
        summary = asyncio.run(DynamicCoordinator(
            store, PlanningWorker(), "planner", 1, Decimal("10"),
            max_processed_tickets=3,
        ).run_until_idle())
        self.assertEqual(summary.planned, 3)
        self.assertEqual(summary.observed, 0)
        self.assertEqual(summary.processed, 3)
        self.assertEqual(summary.state, RunState.STOPPED)
        self.assertEqual(summary.unfinished_ids, ("plan-3",))
        self.assertIn("processing cap", summary.reason)

    def test_help_request_is_accounted_as_assistance_not_security_coverage(self) -> None:
        store = FakeStore(Ticket("source"))

        class RequestingWorker:
            async def execute(self, lease: Lease) -> WorkerResult:
                return WorkerResult(
                    lease.ticket.id, WorkerVerdict.HELP_REQUESTED,
                    help_requests=(HelpRequest(
                        lease.ticket.id, "readback_v1", "Review this captured route", ("artifact",),
                    ),),
                )

        summary = asyncio.run(
            DynamicCoordinator(store, RequestingWorker(), "controller", 1,
                               Decimal("1")).run_until_idle()
        )
        self.assertEqual(summary.help_requested, 1)
        self.assertEqual(summary.blocked, 1)
        self.assertEqual(summary.observed, 0)
        self.assertEqual(summary.negatives, 0)
        self.assertEqual(summary.candidates, 0)

    def test_specialist_ticket_never_falls_through_to_generic_worker(self) -> None:
        store = FakeStore(Ticket("specialist", specialist_key="readback_v1"))
        generic = RecordingWorker()
        unregistered = asyncio.run(
            DynamicCoordinator(store, generic, "controller", 1, Decimal("2")).run_until_idle()
        )
        self.assertEqual(unregistered.state, RunState.INCOMPLETE)
        self.assertEqual(store.attempts["specialist"], 0)
        self.assertEqual(generic.started, {})

        registered = RecordingWorker()
        store.specialists["readback_v1"] = registered
        routed = asyncio.run(
            DynamicCoordinator(store, generic, "controller", 1, Decimal("2")).run_until_idle()
        )
        self.assertEqual(routed.state, RunState.DRAINED)
        self.assertIn("specialist", registered.started)
        self.assertEqual(generic.started, {})

    def test_independent_parallelism_and_shared_resource_serialization(self) -> None:
        store = FakeStore(
            Ticket("a", lock_keys=("account:A",)),
            Ticket("b", lock_keys=("account:B",)),
            Ticket("c", lock_keys=("account:A",)),
        )
        worker = RecordingWorker()
        summary = asyncio.run(
            DynamicCoordinator(store, worker, "controller", 3, Decimal("5")).run_until_idle()
        )
        self.assertEqual(summary.state, RunState.DRAINED)
        self.assertEqual(summary.negatives, 3)
        self.assertEqual(worker.max_concurrent, 2)
        self.assertFalse(worker.lock_collision)
        self.assertGreaterEqual(worker.started["c"], worker.finished["a"])

    def test_dynamic_ticket_waits_for_dependency(self) -> None:
        store = FakeStore(Ticket("map"))

        class DiscoveringWorker(RecordingWorker):
            async def execute(self, lease: Lease) -> WorkerResult:
                self.started[lease.ticket.id] = time.monotonic()
                await asyncio.sleep(0.01)
                self.finished[lease.ticket.id] = time.monotonic()
                new = (Ticket("verify", prerequisites=("map",)),) if lease.ticket.id == "map" else ()
                return WorkerResult(
                    ticket_id=lease.ticket.id,
                    verdict=WorkerVerdict.OBSERVED if lease.ticket.id == "map" else WorkerVerdict.TESTED_NEGATIVE,
                    evidence_ids=(f"evidence:{lease.ticket.id}",),
                    new_tickets=new,
                )

        worker = DiscoveringWorker()
        summary = asyncio.run(
            DynamicCoordinator(store, worker, "controller", 2, Decimal("5")).run_until_idle()
        )
        self.assertEqual(summary.state, RunState.DRAINED)
        self.assertEqual(summary.observed, 1)
        self.assertEqual(summary.negatives, 1)
        self.assertGreaterEqual(worker.started["verify"], worker.finished["map"])

    def test_safe_retry_and_ambiguous_mutation_not_retried(self) -> None:
        store = FakeStore(
            Ticket("read", max_attempts=2, replay_safe=True),
            Ticket("write", max_attempts=3, replay_safe=False),
        )

        class FlakyWorker(RecordingWorker):
            async def execute(self, lease: Lease) -> WorkerResult:
                self.attempt_ids.append((lease.ticket.id, lease.attempt, lease.idempotency_key))
                if lease.ticket.id == "write" or lease.attempt == 1:
                    raise TimeoutError("outcome after send is unknown")
                return WorkerResult(
                    ticket_id=lease.ticket.id,
                    verdict=WorkerVerdict.TESTED_NEGATIVE,
                    evidence_ids=("response:read",),
                )

        worker = FlakyWorker()
        summary = asyncio.run(
            DynamicCoordinator(store, worker, "controller", 2, Decimal("5")).run_until_idle()
        )
        self.assertEqual(summary.state, RunState.INCOMPLETE)
        self.assertEqual(store.attempts["read"], 2)
        self.assertEqual(store.attempts["write"], 1)
        self.assertEqual(summary.retries, 1)
        self.assertEqual(summary.incomplete, 1)
        self.assertEqual({key for ticket, _, key in worker.attempt_ids if ticket == "read"}, {"ticket:read"})

    def test_failure_hook_runs_only_after_permanent_committed_failure(self) -> None:
        store = FakeStore(Ticket("flaky", max_attempts=2, replay_safe=True))
        callback_attempts: list[int] = []

        class Worker:
            async def execute(self, lease: Lease) -> WorkerResult:
                raise OSError("synthetic read transport failure")

        async def after_failure(lease: Lease, disposition: FailureDisposition) -> None:
            self.assertEqual(disposition, FailureDisposition.INCOMPLETE)
            self.assertEqual(store.failure_log[-1][0], lease.ticket.id)
            self.assertEqual(store.failure_log[-1][1], disposition)
            callback_attempts.append(lease.attempt)

        summary = asyncio.run(DynamicCoordinator(
            store, Worker(), "controller", 1, Decimal("5"),
            on_committed_failure=after_failure,
        ).run_until_idle())
        self.assertEqual(summary.state, RunState.INCOMPLETE)
        self.assertEqual(store.attempts["flaky"], 2)
        self.assertEqual([item[1] for item in store.failure_log], [
            FailureDisposition.RETRY, FailureDisposition.INCOMPLETE,
        ])
        self.assertEqual(callback_attempts, [2])

    def test_worker_exception_text_never_enters_durable_failure_reason(self) -> None:
        store = FakeStore(Ticket("read", max_attempts=1, replay_safe=False))
        secret = "Authorization Bearer private-synthetic-token"

        class Worker:
            async def execute(self, _lease: Lease) -> WorkerResult:
                raise OSError(f"upstream error included {secret}")

        summary = asyncio.run(DynamicCoordinator(
            store, Worker(), "controller", 1, Decimal("5"),
        ).run_until_idle())
        self.assertEqual(summary.incomplete, 1)
        self.assertEqual(store.failure_log[0][2], "OSError")
        self.assertNotIn(secret, repr(store.failure_log))

    def test_worker_exception_type_name_is_not_a_durable_failure_reason(self) -> None:
        store = FakeStore(Ticket("read", max_attempts=1, replay_safe=False))
        private_name = "Bearer_private_synthetic_token"
        private_exception = type(private_name, (RuntimeError,), {})

        class Worker:
            async def execute(self, _lease: Lease) -> WorkerResult:
                raise private_exception("another private synthetic token")

        asyncio.run(DynamicCoordinator(
            store, Worker(), "controller", 1, Decimal("5"),
        ).run_until_idle())
        self.assertEqual(store.failure_log[0][2], "WorkerException")
        self.assertNotIn(private_name, repr(store.failure_log))

    def test_budget_and_policy_stop_leave_honest_unfinished_state(self) -> None:
        store = FakeStore(Ticket("a"), Ticket("b"))
        worker = RecordingWorker()
        summary = asyncio.run(
            DynamicCoordinator(store, worker, "controller", 2, Decimal("1")).run_until_idle()
        )
        self.assertEqual(summary.state, RunState.INCOMPLETE)
        self.assertEqual(summary.processed, 1)
        self.assertEqual(len(summary.unfinished_ids), 1)

        stopped = FakeStore(Ticket("x"))
        stopped.stop_reason = "engagement window closed"
        stopped_summary = asyncio.run(
            DynamicCoordinator(stopped, RecordingWorker(), "controller", 1, Decimal("1")).run_until_idle()
        )
        self.assertEqual(stopped_summary.state, RunState.STOPPED)
        self.assertEqual(stopped_summary.processed, 0)
        self.assertEqual(stopped_summary.unfinished_ids, ("x",))

    def test_worker_verdict_requires_evidence_and_cannot_self_verify(self) -> None:
        with self.assertRaises(ValueError):
            WorkerResult("a", "VERIFIED")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            WorkerResult("a", WorkerVerdict.CANDIDATE)
        with self.assertRaises(ValueError):
            HelpRequest("a", "browser", "inspect signature", ())
        with self.assertRaisesRegex(ValueError, "source evidence"):
            WorkerResult("a", WorkerVerdict.BLOCKED, new_tickets=(Ticket("child"),))

    def test_lease_loss_cancels_worker_and_marks_ambiguous_attempt_incomplete(self) -> None:
        store = FakeStore(Ticket("write", timeout_seconds=0.5, max_attempts=3, replay_safe=True))
        store.fail_heartbeat = True

        class LongWorker:
            cancelled = False

            async def execute(self, lease: Lease) -> WorkerResult:
                try:
                    await asyncio.sleep(0.2)
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise
                return WorkerResult(
                    lease.ticket.id,
                    WorkerVerdict.TESTED_NEGATIVE,
                    evidence_ids=("response",),
                )

        worker = LongWorker()
        summary = asyncio.run(
            DynamicCoordinator(
                store,
                worker,
                "controller",
                1,
                Decimal("5"),
                lease_seconds=0.03,
                heartbeat_interval_seconds=0.005,
            ).run_until_idle()
        )
        self.assertTrue(worker.cancelled)
        self.assertGreaterEqual(store.heartbeat_calls, 1)
        self.assertEqual(summary.state, RunState.INCOMPLETE)
        self.assertEqual(summary.retries, 0)
        self.assertEqual(store.attempts["write"], 1)
        self.assertEqual(store.failure_log[0][1], FailureDisposition.INCOMPLETE)

    def test_stop_interrupts_active_work_and_preserves_pending_ticket(self) -> None:
        store = FakeStore(
            Ticket("active", timeout_seconds=5),
            Ticket("pending", prerequisites=("active",)),
        )

        class LongWorker:
            def __init__(self) -> None:
                self.started = asyncio.Event()
                self.cancelled = False

            async def execute(self, lease: Lease) -> WorkerResult:
                self.started.set()
                try:
                    await asyncio.sleep(5)
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise
                raise AssertionError("the stopped worker should not finish")

        failure_callbacks: list[str] = []

        async def after_failure(lease: Lease, _disposition: FailureDisposition) -> None:
            failure_callbacks.append(lease.ticket.id)

        async def scenario() -> tuple[RunState, tuple[str, ...], Decimal, LongWorker]:
            worker = LongWorker()
            run = asyncio.create_task(
                DynamicCoordinator(
                    store, worker, "controller", 1, Decimal("5"),
                    stop_check_interval_seconds=0.01,
                    on_committed_failure=after_failure,
                ).run_until_idle()
            )
            await asyncio.wait_for(worker.started.wait(), 1)
            store.stop_reason = "operator stopped engagement"
            summary = await asyncio.wait_for(run, 1)
            return summary.state, summary.unfinished_ids, summary.spent_usd, worker

        state, unfinished, charged, worker = asyncio.run(scenario())
        self.assertEqual(state, RunState.STOPPED)
        self.assertTrue(worker.cancelled)
        self.assertEqual(unfinished, ("active", "pending"))
        self.assertEqual(charged, Decimal("1"))
        self.assertEqual(store.attempts["pending"], 0)
        self.assertEqual(store.failure_log[0][1], FailureDisposition.INCOMPLETE)
        self.assertEqual(failure_callbacks, [])

    def test_fatal_result_write_cancels_sibling_worker(self) -> None:
        class FailingStore(FakeStore):
            async def record_result(self, lease: Lease, result: WorkerResult) -> None:
                if lease.ticket.id == "commit-fails":
                    raise RuntimeError("durable result write failed")
                await super().record_result(lease, result)

        store = FailingStore(Ticket("commit-fails"), Ticket("sibling", timeout_seconds=5))

        class Worker:
            def __init__(self) -> None:
                self.sibling_started = asyncio.Event()
                self.sibling_cancelled = False

            async def execute(self, lease: Lease) -> WorkerResult:
                if lease.ticket.id == "sibling":
                    self.sibling_started.set()
                    try:
                        await asyncio.sleep(5)
                    except asyncio.CancelledError:
                        self.sibling_cancelled = True
                        raise
                    raise AssertionError("sibling worker should be cancelled")
                await self.sibling_started.wait()
                return WorkerResult(
                    lease.ticket.id, WorkerVerdict.TESTED_NEGATIVE,
                    evidence_ids=("response:commit-fails",),
                )

        async def scenario() -> Worker:
            worker = Worker()
            coordinator = DynamicCoordinator(
                store, worker, "controller", 2, Decimal("5"),
                stop_check_interval_seconds=0.01,
            )
            with self.assertRaisesRegex(RuntimeError, "durable result write failed"):
                await asyncio.wait_for(coordinator.run_until_idle(), 1)
            return worker

        worker = asyncio.run(scenario())
        self.assertTrue(worker.sibling_cancelled)
        self.assertEqual(store.failure_log[0][0], "sibling")
        self.assertEqual(store.failure_log[0][1], FailureDisposition.INCOMPLETE)
        self.assertNotIn("sibling", store.results)

    def test_stop_does_not_interrupt_durable_failure_recording_twice(self) -> None:
        class SlowFailureStore(FakeStore):
            async def record_failure(
                self, lease: Lease, disposition: FailureDisposition, reason: str
            ) -> bool:
                if lease.ticket.id == "slow-record":
                    await asyncio.sleep(0.05)
                return await super().record_failure(lease, disposition, reason)

        store = SlowFailureStore(Ticket("fast-record", timeout_seconds=5),
                                 Ticket("slow-record", timeout_seconds=5))

        class Worker:
            def __init__(self) -> None:
                self.started = set()
                self.both_started = asyncio.Event()

            async def execute(self, lease: Lease) -> WorkerResult:
                self.started.add(lease.ticket.id)
                if len(self.started) == 2:
                    self.both_started.set()
                await asyncio.sleep(5)
                raise AssertionError("the stopped workers should not finish")

        async def scenario() -> RunState:
            worker = Worker()
            run = asyncio.create_task(
                DynamicCoordinator(
                    store, worker, "controller", 2, Decimal("5"),
                    stop_check_interval_seconds=0.01,
                ).run_until_idle()
            )
            await asyncio.wait_for(worker.both_started.wait(), 1)
            store.stop_reason = "operator stopped engagement"
            return (await asyncio.wait_for(run, 1)).state

        self.assertEqual(asyncio.run(scenario()), RunState.STOPPED)
        self.assertEqual(
            {ticket_id for ticket_id, _, _ in store.failure_log},
            {"fast-record", "slow-record"},
        )


if __name__ == "__main__":
    unittest.main()
