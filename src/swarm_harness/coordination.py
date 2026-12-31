"""Deterministic dispatch for short-lived pentest workers.

The store is the authority for policy admission, prerequisites, durable leases,
cross-process resource locks, and atomic result/new-ticket writes.  This module
adds bounded local fan-out and deliberately has no ``VERIFIED`` worker verdict.
"""

from __future__ import annotations

import asyncio
import math
import re
import time
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from typing import Awaitable, Callable, Protocol, Sequence

from .contracts import Candidate
from .persona_sessions import SessionError
from .policy import PolicyBlocked


class WorkerVerdict(str, Enum):
    OBSERVED = "OBSERVED"  # Mapping evidence, no security-negative claim.
    PLANNED = "PLANNED"  # A bounded, evidence-linked proposal; no target observation.
    CANDIDATE = "CANDIDATE"
    TESTED_NEGATIVE = "TESTED_NEGATIVE"
    BLOCKED = "BLOCKED"
    INCOMPLETE = "INCOMPLETE"
    HELP_REQUESTED = "HELP_REQUESTED"


class FailureDisposition(str, Enum):
    RETRY = "RETRY"
    INCOMPLETE = "INCOMPLETE"


class RunState(str, Enum):
    DRAINED = "DRAINED"  # Queue drained; says nothing about engagement coverage.
    INCOMPLETE = "INCOMPLETE"
    STOPPED = "STOPPED"


class LeaseLost(RuntimeError):
    """The store no longer confirms ownership of an executing ticket."""


def safe_failure_category(exc: BaseException) -> str:
    """Persist a fixed category, never target-facing exception text or type names.

    Network and parser exceptions can include a URL, header, response fragment,
    or credential in their message. Dynamically defined class names are no
    safer, so the durable event uses only controller-owned labels.
    """

    if isinstance(exc, LeaseLost):
        return "LeaseLost"
    if isinstance(exc, PolicyBlocked):
        return "PolicyBlocked"
    if isinstance(exc, SessionError):
        return "SessionError"
    # Import at call time: the model adapter uses Lease from this module.
    # These are controller-owned classes, so their fixed labels are safe to
    # persist without exposing provider response text or arbitrary class names.
    from .model_adapter import DuplicateModelCall, ModelCallUncertain, ModelOutputRejected
    from .model_wallet import WalletDenied
    from .proposal_admission import ProposalRejected

    if isinstance(exc, ModelCallUncertain):
        return "ModelCallUncertain"
    if isinstance(exc, ModelOutputRejected):
        return "ModelOutputRejected"
    if isinstance(exc, WalletDenied):
        return "WalletDenied"
    if isinstance(exc, DuplicateModelCall):
        return "DuplicateModelCall"
    if isinstance(exc, ProposalRejected):
        return "ProposalRejected"
    if isinstance(exc, asyncio.CancelledError):
        return "CancelledError"
    if isinstance(exc, TimeoutError):
        return "TimeoutError"
    if isinstance(exc, ConnectionError):
        return "ConnectionError"
    if isinstance(exc, OSError):
        return "OSError"
    if isinstance(exc, ValueError):
        return "ValueError"
    return "WorkerException"


class SchedulableTicket(Protocol):
    """Execution view that a canonical MissionTicket can implement."""

    id: str
    priority: float
    lock_keys: tuple[str, ...]
    max_cost_usd: Decimal
    timeout_seconds: float
    max_attempts: int
    replay_safe: bool


@dataclass(frozen=True)
class SpecialistRegistration:
    """Controller-approved, read-only bounds for a typed help request.

    The source mission supplies the persona and safe HTTP allowlist. Workers
    cannot request a different target, tool, action, or mutation through this
    registration. A key is versioned by the operator when its worker changes.
    """

    key: str
    worker: Worker = field(repr=False, compare=False)
    request_budget: int
    timeout_seconds: float = 60.0
    max_attempts: int = 1

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}_v[1-9][0-9]*", self.key):
            raise ValueError("specialist key must be a simple versioned identifier")
        if (not callable(getattr(self.worker, "execute", None))
                or not isinstance(self.request_budget, int) or isinstance(self.request_budget, bool)
                or self.request_budget < 1 or not math.isfinite(self.timeout_seconds)
                or self.timeout_seconds <= 0 or not isinstance(self.max_attempts, int)
                or isinstance(self.max_attempts, bool) or self.max_attempts < 1):
            raise ValueError("specialist execution bounds must be positive")


@dataclass(frozen=True)
class Lease:
    ticket: SchedulableTicket
    lease_id: str
    owner: str
    attempt: int
    expires_at_monotonic: float
    idempotency_key: str | None


@dataclass(frozen=True)
class HelpRequest:
    source_ticket_id: str
    specialist: str
    question: str
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.source_ticket_id or not self.specialist or not self.question:
            raise ValueError("help request requires source, specialist, and question")
        if not self.evidence_ids:
            raise ValueError("help request requires evidence references")
        if len(self.question) > 500:
            raise ValueError("help request question exceeds 500 characters")


@dataclass(frozen=True)
class WorkerResult:
    ticket_id: str
    verdict: WorkerVerdict
    evidence_ids: tuple[str, ...] = ()
    cost_usd: Decimal = Decimal("0")
    detail: str = ""
    new_tickets: tuple[SchedulableTicket, ...] = ()
    help_requests: tuple[HelpRequest, ...] = ()
    candidate: Candidate | None = None

    def __post_init__(self) -> None:
        if not self.ticket_id:
            raise ValueError("worker result requires a ticket ID")
        if not isinstance(self.verdict, WorkerVerdict):
            raise ValueError("worker cannot submit an unknown verdict or VERIFIED")
        if self.cost_usd < 0:
            raise ValueError("worker cost cannot be negative")
        if self.verdict in (WorkerVerdict.OBSERVED, WorkerVerdict.PLANNED,
                            WorkerVerdict.CANDIDATE, WorkerVerdict.TESTED_NEGATIVE):
            if not self.evidence_ids:
                raise ValueError("candidate and negative results require evidence")
        if self.verdict is WorkerVerdict.CANDIDATE:
            if self.candidate is None or self.candidate.ticket_id != self.ticket_id:
                raise ValueError("candidate result needs a matching candidate payload")
        elif self.candidate is not None:
            raise ValueError("only a candidate result may carry a candidate payload")
        if self.verdict is WorkerVerdict.HELP_REQUESTED and not self.help_requests:
            raise ValueError("HELP_REQUESTED requires a typed help request")
        if any(request.source_ticket_id != self.ticket_id for request in self.help_requests):
            raise ValueError("help request must reference its source ticket")
        if self.help_requests and self.new_tickets:
            raise ValueError("help requests cannot supply worker-authored child tickets")
        if len(self.help_requests) > 3:
            raise ValueError("at most three specialist requests per result")
        if len(self.new_tickets) > 8:
            raise ValueError("at most eight child tickets per result")
        child_ids = tuple(child.id for child in self.new_tickets)
        if len(set(child_ids)) != len(child_ids) or self.ticket_id in child_ids:
            raise ValueError("child ticket IDs must be unique and cannot include the source")
        if self.new_tickets and not (
            self.evidence_ids or any(request.evidence_ids for request in self.help_requests)
        ):
            raise ValueError("dynamic child tickets require source evidence")


class TicketStore(Protocol):
    """Durable authority; each method must be safe with multiple coordinators.

    ``try_lease`` atomically rechecks admission, dependencies, all lock keys,
    policy, and lease expiry.  An expired lease for an unsafe persistent action
    must become INCOMPLETE unless authoritative recovery proves no effect.
    ``record_result`` atomically commits the verdict, help requests, and any
    newly admitted tickets. A child needs lease-produced source evidence, and
    its admission event records the proposer and source artifact IDs. It must
    reject a VERIFIED verdict independently. ``record_failure`` returns true
    only when it commits a new durable failure; an idempotent or late failure
    returns false and cannot trigger fresh controller decisions.
    """

    async def list_ready(self) -> Sequence[SchedulableTicket]: ...

    async def try_lease(
        self, ticket_id: str, owner: str, lease_seconds: float
    ) -> Lease | None: ...

    async def record_result(self, lease: Lease, result: WorkerResult) -> None: ...

    async def heartbeat(self, lease: Lease, lease_seconds: float) -> bool: ...

    async def record_failure(
        self, lease: Lease, disposition: FailureDisposition, reason: str
    ) -> bool: ...

    async def list_unfinished(self) -> Sequence[str]: ...

    async def stop_requested(self) -> str | None: ...

    def specialist_worker(self, key: str) -> Worker | None: ...


class Worker(Protocol):
    async def execute(self, lease: Lease) -> WorkerResult: ...


@dataclass(frozen=True)
class RunSummary:
    state: RunState
    processed: int
    candidates: int
    negatives: int
    blocked: int
    incomplete: int
    retries: int
    spent_usd: Decimal
    unfinished_ids: tuple[str, ...]
    reason: str = ""
    observed: int = 0
    planned: int = 0
    help_requested: int = 0


@dataclass(frozen=True)
class _AttemptOutcome:
    result: WorkerResult | None
    disposition: FailureDisposition | None
    charged_cost: Decimal


@dataclass
class DynamicCoordinator:
    store: TicketStore
    worker: Worker
    owner: str
    max_workers: int
    max_spend_usd: Decimal
    lease_seconds: float = 120.0
    heartbeat_interval_seconds: float = 10.0
    deadline_seconds: float | None = None
    max_processed_tickets: int = 1000
    stop_check_interval_seconds: float = 1.0
    on_committed_result: Callable[[Lease, WorkerResult], Awaitable[None]] | None = None
    # This hook receives only newly committed terminal failures, never a
    # retry or cancellation. It may inspect durable lock state before
    # admitting independent work, but must not replay the failed ticket.
    on_committed_failure: Callable[[Lease, FailureDisposition], Awaitable[None]] | None = None
    _clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    def __post_init__(self) -> None:
        if not self.owner or self.max_workers < 1:
            raise ValueError("owner and positive max_workers are required")
        if (
            self.max_spend_usd < 0
            or self.lease_seconds <= 0
            or self.heartbeat_interval_seconds <= 0
            or self.stop_check_interval_seconds <= 0
        ):
            raise ValueError("budget must be nonnegative and lease/heartbeat/stop polling positive")
        if self.deadline_seconds is not None and self.deadline_seconds <= 0:
            raise ValueError("deadline must be positive")
        if (not isinstance(self.max_processed_tickets, int)
                or isinstance(self.max_processed_tickets, bool)
                or self.max_processed_tickets < 1):
            raise ValueError("positive ticket processing cap is required")

    async def run_until_idle(self) -> RunSummary:
        """Drain currently actionable tickets and tickets they dynamically add.

        No new ticket is leased after a policy stop, deadline, or budget cap.
        A stop cancels in-flight work and records those attempts as incomplete.
        Remaining work is reported as INCOMPLETE; the scheduler never labels a
        pentest complete.
        """

        started = self._clock()
        active: dict[asyncio.Task[_AttemptOutcome], Lease] = {}
        skipped_claims: set[str] = set()
        reserved = Decimal("0")
        spent = Decimal("0")
        processed = observed = planned = candidates = negatives = blocked = incomplete = retries = help_requested = 0
        stop_reason = ""

        try:
            while True:
                if not stop_reason:
                    stop_reason = await self.store.stop_requested() or ""
                if not stop_reason and self.deadline_seconds is not None:
                    if self._clock() - started >= self.deadline_seconds:
                        stop_reason = "coordinator deadline reached"
                if not stop_reason and processed >= self.max_processed_tickets:
                    stop_reason = "coordinator ticket processing cap reached"

                if not stop_reason:
                    ready = sorted(await self.store.list_ready(), key=lambda t: (-t.priority, t.id))
                    active_ids = {lease.ticket.id for lease in active.values()}
                    active_locks = {
                        key for lease in active.values() for key in lease.ticket.lock_keys
                    }
                    for ticket in ready:
                        if len(active) >= self.max_workers or processed + len(active) >= self.max_processed_tickets:
                            break
                        if ticket.id in active_ids or ticket.id in skipped_claims:
                            continue
                        specialist_key = getattr(ticket, "specialist_key", None)
                        if (specialist_key is not None
                                and self.store.specialist_worker(specialist_key) is None):
                            # Leave it READY for a coordinator explicitly configured
                            # with that specialist. Never fall through to the generic worker.
                            continue
                        if set(ticket.lock_keys) & active_locks:
                            continue
                        if ticket.max_cost_usd > self.max_spend_usd - spent - reserved:
                            continue
                        if (
                            ticket.max_cost_usd < 0
                            or ticket.timeout_seconds <= 0
                            or ticket.max_attempts < 1
                        ):
                            raise ValueError(f"invalid execution bounds for {ticket.id}")
                        lease = await self.store.try_lease(
                            ticket.id,
                            self.owner,
                            max(self.lease_seconds, ticket.timeout_seconds + 5),
                        )
                        if lease is None:
                            skipped_claims.add(ticket.id)
                            continue
                        if lease.ticket.id != ticket.id or lease.attempt < 1:
                            raise ValueError("store returned an invalid lease")
                        if (
                            lease.ticket.max_cost_usd != ticket.max_cost_usd
                            or lease.ticket.lock_keys != ticket.lock_keys
                        ):
                            raise ValueError("ticket changed between listing and leasing")
                        reserved += ticket.max_cost_usd
                        active_locks.update(ticket.lock_keys)
                        active_ids.add(ticket.id)
                        task = asyncio.create_task(self._run_one(lease))
                        active[task] = lease
                else:
                    for task in active:
                        if not task.done() and not task.cancelling():
                            task.cancel()

                if not active:
                    break

                wait_seconds = self.stop_check_interval_seconds
                if self.deadline_seconds is not None and not stop_reason:
                    wait_seconds = min(
                        wait_seconds,
                        max(0.0, self.deadline_seconds - (self._clock() - started)),
                    )
                done, _ = await asyncio.wait(
                    active,
                    timeout=None if stop_reason else wait_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    lease = active.pop(task)
                    reserved -= lease.ticket.max_cost_usd
                    if task.cancelled():
                        # The target action may already have happened. Charge the
                        # whole reservation and leave the attempt incomplete.
                        spent += lease.ticket.max_cost_usd
                        incomplete += 1
                        continue
                    outcome = await task  # Storage failures are fatal, never silently retried.
                    spent += outcome.charged_cost
                    if outcome.disposition is FailureDisposition.RETRY:
                        retries += 1
                    elif outcome.disposition is FailureDisposition.INCOMPLETE:
                        incomplete += 1
                    elif outcome.result is not None:
                        processed += 1
                        if outcome.result.verdict is WorkerVerdict.OBSERVED:
                            observed += 1
                        elif outcome.result.verdict is WorkerVerdict.PLANNED:
                            planned += 1
                        elif outcome.result.verdict is WorkerVerdict.CANDIDATE:
                            candidates += 1
                        elif outcome.result.verdict is WorkerVerdict.TESTED_NEGATIVE:
                            negatives += 1
                        elif outcome.result.verdict in (WorkerVerdict.BLOCKED, WorkerVerdict.HELP_REQUESTED):
                            if outcome.result.verdict is WorkerVerdict.HELP_REQUESTED:
                                help_requested += 1
                            persistent = getattr(getattr(lease.ticket, "mission", None),
                                                 "persistent_action", False)
                            if persistent:
                                incomplete += 1
                            else:
                                blocked += 1
                        elif outcome.result.verdict is WorkerVerdict.INCOMPLETE:
                            incomplete += 1
                skipped_claims.clear()
        except BaseException:
            # A failed durable write or scheduler read cannot leave sibling
            # workers acting on the target without supervision.
            await self._cancel_tasks(*active)
            raise

        unfinished = tuple(await self.store.list_unfinished())
        if stop_reason:
            state = RunState.STOPPED
        elif unfinished:
            state = RunState.INCOMPLETE
        else:
            state = RunState.DRAINED
        if not stop_reason and unfinished:
            stop_reason = "no eligible work under current prerequisites, locks, or budget"
        return RunSummary(
            state=state,
            processed=processed,
            candidates=candidates,
            negatives=negatives,
            blocked=blocked,
            incomplete=incomplete,
            retries=retries,
            spent_usd=spent,
            unfinished_ids=unfinished,
            reason=stop_reason,
            observed=observed,
            planned=planned,
            help_requested=help_requested,
        )

    async def _run_one(self, lease: Lease) -> _AttemptOutcome:
        ticket = lease.ticket
        specialist_key = getattr(ticket, "specialist_key", None)
        worker = (self.store.specialist_worker(specialist_key)
                  if specialist_key is not None else self.worker)
        if worker is None:
            committed = await self.store.record_failure(
                lease, FailureDisposition.INCOMPLETE,
                "specialist implementation is no longer registered",
            )
            if committed and self.on_committed_failure is not None:
                await self.on_committed_failure(lease, FailureDisposition.INCOMPLETE)
            return _AttemptOutcome(None, FailureDisposition.INCOMPLETE, ticket.max_cost_usd)
        execution = asyncio.create_task(worker.execute(lease))
        heartbeat = asyncio.create_task(self._heartbeat_loop(lease))
        try:
            done, _ = await asyncio.wait(
                (execution, heartbeat),
                timeout=ticket.timeout_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if heartbeat in done:
                heartbeat.result()  # Raises LeaseLost or a store error.
                raise LeaseLost("heartbeat loop stopped unexpectedly")
            if execution not in done:
                raise TimeoutError("worker exceeded per-ticket wall-clock limit")
            result = execution.result()
            if result.ticket_id != ticket.id:
                raise ValueError("worker result ticket ID does not match lease")
            if result.cost_usd > ticket.max_cost_usd:
                raise ValueError("worker exceeded per-ticket cost ceiling")
        except (Exception, asyncio.CancelledError) as exc:
            await self._cancel_tasks(execution, heartbeat)
            # A timeout may happen after a persistent action reached the target.
            # Retrying is safe only when the canonical ticket explicitly says so.
            retry = (
                ticket.replay_safe
                and lease.attempt < ticket.max_attempts
                and isinstance(exc, (TimeoutError, ConnectionError, OSError))
                and not isinstance(exc, LeaseLost)
            )
            disposition = (
                FailureDisposition.RETRY if retry else FailureDisposition.INCOMPLETE
            )
            reason = safe_failure_category(exc)
            committed = await self.store.record_failure(lease, disposition, reason)
            if isinstance(exc, asyncio.CancelledError):
                raise
            if (committed and disposition is FailureDisposition.INCOMPLETE
                    and self.on_committed_failure is not None):
                await self.on_committed_failure(lease, disposition)
            return _AttemptOutcome(None, disposition, ticket.max_cost_usd)
        await self._cancel_tasks(heartbeat)
        await self.store.record_result(lease, result)
        # A controller-owned planner may react to a durable observation while
        # sibling tickets continue. It never sees an uncommitted worker claim.
        # Planner failure is fatal to the run, so no sibling keeps acting
        # without the controller being able to account for its decisions.
        if self.on_committed_result is not None:
            await self.on_committed_result(lease, result)
        return _AttemptOutcome(result, None, result.cost_usd)

    async def _heartbeat_loop(self, lease: Lease) -> None:
        ttl = max(self.lease_seconds, lease.ticket.timeout_seconds + 5)
        interval = min(self.heartbeat_interval_seconds, ttl / 3)
        while True:
            await asyncio.sleep(interval)
            try:
                owned = await self.store.heartbeat(lease, ttl)
            except Exception as exc:
                raise LeaseLost(
                    f"could not confirm lease ownership for {lease.ticket.id}"
                ) from exc
            if not owned:
                raise LeaseLost(f"lease ownership lost for {lease.ticket.id}")

    @staticmethod
    async def _cancel_tasks(*tasks: asyncio.Task[object]) -> None:
        for task in tasks:
            if not task.done() and not task.cancelling():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
