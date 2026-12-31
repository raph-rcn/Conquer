"""Controller-owned follow-up for durable proof-ready candidates.

This module admits and dispatches code-registered verifier plans. It never
interprets a hunter assertion as proof. A verifier implementation must run its
own controls and commit a result through ``PostgresStore.record_verification``;
the store enforces a separate worker/lease and artifact provenance.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import StrEnum
import inspect
import re
import time
from typing import Awaitable, Callable, Protocol, Sequence
from uuid import NAMESPACE_URL, uuid5

from .contracts import CandidateStatus, MissionTicket
from .authz_assessment import ProtectedAccessExpectation
from .coordination import FailureDisposition, Lease, LeaseLost
from .policy import PolicyBlocked
from .storage import StoredTicket


class ProofReadyCandidate(Protocol):
    candidate_id: str
    engagement_id: str
    hunter_ticket_id: str
    hunter_worker_id: str
    owner_persona: str
    attacker_persona: str
    protected_effect: str
    baseline_artifacts: tuple[str, ...]
    proof_artifacts: tuple[str, ...]
    control_artifacts: tuple[str, ...]
    hunter_ticket: StoredTicket
    assigned_verifier_ticket_id: str | None
    assigned_verifier_worker_id: str | None


class VerifierStore(Protocol):
    engagement_id: str

    def list_candidates_ready_for_verification(
        self, *, after_candidate_id: str | None = None, limit: int = 256,
    ) -> Sequence[ProofReadyCandidate]: ...
    def admit_verifier_ticket(
        self, candidate_id: str, ticket: StoredTicket, verifier_worker_id: str,
        *, registration_key: str | None = None,
        authorization_basis: ProtectedAccessExpectation | None = None,
    ) -> bool: ...
    async def try_lease(self, ticket_id: str, owner: str, lease_seconds: float) -> Lease | None: ...
    async def record_failure(
        self, lease: Lease, disposition: FailureDisposition, reason: str,
    ) -> bool: ...
    async def heartbeat(self, lease: Lease, lease_seconds: float) -> bool: ...
    def candidate_status(self, candidate_id: str) -> CandidateStatus: ...
    async def stop_requested(self) -> str | None: ...


VerifierPlan = Callable[[ProofReadyCandidate, str], StoredTicket]
VerifierExecutor = Callable[[Lease, ProofReadyCandidate], Awaitable[None] | None]
VerifierSelector = Callable[[ProofReadyCandidate], bool]


@dataclass(frozen=True, slots=True)
class VerifierRegistration:
    """Code-owned plan and executor for one vulnerability-specific proof class."""

    key: str
    worker_id: str
    matches: VerifierSelector
    build_ticket: VerifierPlan
    execute: VerifierExecutor
    authorization_basis: ProtectedAccessExpectation | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}_v[1-9][0-9]*", self.key):
            raise ValueError("verifier registration key must be versioned")
        if not self.worker_id or any(ord(char) < 33 for char in self.worker_id):
            raise ValueError("verifier worker ID must be nonempty and printable")
        if not all(callable(item) for item in (self.matches, self.build_ticket, self.execute)):
            raise ValueError("verifier registration requires selector, plan and executor")


class FollowupState(StrEnum):
    UNMATCHED = "UNMATCHED"
    DEFERRED = "DEFERRED"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True, slots=True)
class FollowupOutcome:
    candidate_id: str
    state: FollowupState
    verifier_ticket_id: str | None = None
    reason: str = ""
    newly_admitted: bool = False


class VerifierFollowupController:
    """Poll durable candidates, admit exact plans, dispatch separate verifiers.

    The registry is explicitly supplied by the controller. An unregistered or
    ambiguous candidate remains pending. A restart can pick up an admitted
    READY verifier only when the same versioned registration is present.
    """

    def __init__(
        self, store: VerifierStore, registrations: Sequence[VerifierRegistration],
        *, lease_seconds: float = 30.0,
    ) -> None:
        if lease_seconds <= 0:
            raise ValueError("positive verifier lease duration required")
        keys = [registration.key for registration in registrations]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate verifier registration key")
        self.store = store
        self.registrations = tuple(registrations)
        self.lease_seconds = lease_seconds

    def _plan(self, candidate: ProofReadyCandidate) -> tuple[VerifierRegistration, StoredTicket] | None:
        matches = [registration for registration in self.registrations if registration.matches(candidate)]
        if not matches:
            return None
        if len(matches) != 1:
            raise ValueError("candidate matched multiple verifier registrations")
        registration = matches[0]
        if registration.worker_id == candidate.hunter_worker_id:
            raise ValueError("hunter cannot own its verifier registration")
        ticket_id = str(uuid5(
            NAMESPACE_URL,
            f"verifier-followup-v1:{candidate.engagement_id}:{candidate.candidate_id}:{registration.key}",
        ))
        ticket = registration.build_ticket(candidate, ticket_id)
        if not isinstance(ticket, StoredTicket):
            raise TypeError("verifier plan must build a stored ticket")
        mission: MissionTicket = ticket.mission
        hunter = candidate.hunter_ticket.mission
        if (
            mission.ticket_id != ticket_id
            or mission.engagement_id != self.store.engagement_id
            or candidate.engagement_id != self.store.engagement_id
            or mission.target_url != hunter.target_url
            or mission.persona != candidate.attacker_persona
            or hunter.ticket_id != candidate.hunter_ticket_id
            or hunter.persona != candidate.attacker_persona
            or candidate.hunter_ticket_id not in mission.prerequisites
        ):
            raise ValueError("verifier plan does not preserve candidate and hunter binding")
        if not (candidate.baseline_artifacts and candidate.proof_artifacts and candidate.control_artifacts):
            raise ValueError("candidate lacks baseline, protected effect or control artifacts")
        return registration, ticket

    async def run_ready(
        self, *, limit: int = 8, scan_limit: int = 1024,
        after_candidate_id: str | None = None,
    ) -> tuple[FollowupOutcome, ...]:
        if limit < 1 or scan_limit < limit or scan_limit > 4096:
            raise ValueError("verifier limit must be positive and scan limit 1–4096")
        if await self.store.stop_requested():
            return ()
        outcomes: list[FollowupOutcome] = []
        cursor = after_candidate_id
        scanned = attempted = 0
        while scanned < scan_limit and attempted < limit:
            page = self.store.list_candidates_ready_for_verification(
                after_candidate_id=cursor, limit=min(256, scan_limit - scanned),
            )
            if not page:
                break
            for candidate in page:
                if await self.store.stop_requested():
                    return tuple(outcomes)
                cursor = candidate.candidate_id
                scanned += 1
                if attempted >= limit:
                    break
                outcome = await self._run_one(candidate)
                outcomes.append(outcome)
                if outcome.state in {
                    FollowupState.VERIFIED, FollowupState.REJECTED,
                    FollowupState.BLOCKED, FollowupState.INCOMPLETE,
                }:
                    attempted += 1
            if await self.store.stop_requested():
                break
        return tuple(outcomes)

    async def _run_one(self, candidate: ProofReadyCandidate) -> FollowupOutcome:
        try:
            plan = self._plan(candidate)
        except Exception as exc:
            # A broken registration for one candidate must not starve other
            # independent proof-ready work. No verifier ticket was admitted.
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.DEFERRED,
                reason=f"verifier plan rejected: {type(exc).__name__}",
            )
        if plan is None:
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.UNMATCHED,
                reason="no code-registered verifier plan matches",
            )
        registration, ticket = plan
        if candidate.assigned_verifier_ticket_id is not None and (
            candidate.assigned_verifier_ticket_id != ticket.id
            or candidate.assigned_verifier_worker_id != registration.worker_id
        ):
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.DEFERRED,
                candidate.assigned_verifier_ticket_id,
                "existing assignment needs its original verifier registration",
            )
        try:
            admitted = self.store.admit_verifier_ticket(
                candidate.candidate_id, ticket, registration.worker_id,
                registration_key=registration.key,
                authorization_basis=registration.authorization_basis,
            )
        except (ValueError, PolicyBlocked) as exc:
            # Another controller may have assigned/resolved this candidate, or
            # policy may now deny the plan. The durable transaction decides.
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.DEFERRED, ticket.id,
                f"admission declined: {exc}",
            )
        try:
            lease = await self.store.try_lease(
                ticket.id, registration.worker_id,
                max(self.lease_seconds, ticket.timeout_seconds + 5),
            )
        except PolicyBlocked as exc:
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.DEFERRED, ticket.id,
                f"verifier lease denied: {exc}", admitted,
            )
        if lease is None:
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.DEFERRED, ticket.id,
                "verifier ticket is not currently leaseable", admitted,
            )
        if lease.ticket != ticket:
            await self.store.record_failure(
                lease, FailureDisposition.INCOMPLETE,
                "versioned verifier plan differs from durable admitted ticket",
            )
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.INCOMPLETE, ticket.id,
                "versioned verifier plan changed after admission", admitted,
            )
        try:
            await self._execute_with_heartbeat(registration, lease, candidate)
            final = self.store.candidate_status(candidate.candidate_id)
            if final not in {
                CandidateStatus.VERIFIED, CandidateStatus.REJECTED, CandidateStatus.BLOCKED,
            }:
                raise RuntimeError("verifier returned without a durable terminal proof decision")
        except (Exception, asyncio.CancelledError) as exc:
            # A partially completed proof cannot be retried automatically:
            # the target may have changed, and leases/locks need reconciliation.
            await self.store.record_failure(
                lease, FailureDisposition.INCOMPLETE,
                f"verifier follow-up failed: {type(exc).__name__}",
            )
            if isinstance(exc, asyncio.CancelledError):
                raise
            # A verifier may have committed its result and then failed during
            # postprocessing. Durable terminal state takes precedence.
            final = self.store.candidate_status(candidate.candidate_id)
            if final in {
                CandidateStatus.VERIFIED, CandidateStatus.REJECTED, CandidateStatus.BLOCKED,
            }:
                return FollowupOutcome(
                    candidate.candidate_id, FollowupState(final.value), ticket.id,
                    f"post-decision verifier error: {type(exc).__name__}", admitted,
                )
            return FollowupOutcome(
                candidate.candidate_id, FollowupState.INCOMPLETE, ticket.id,
                type(exc).__name__, admitted,
            )
        return FollowupOutcome(
            candidate.candidate_id, FollowupState(final.value), ticket.id,
            newly_admitted=admitted,
        )

    async def _execute_with_heartbeat(
        self, registration: VerifierRegistration, lease: Lease,
        candidate: ProofReadyCandidate,
    ) -> None:
        if inspect.iscoroutinefunction(registration.execute):
            execution = asyncio.create_task(registration.execute(lease, candidate))
        else:
            # Keep the event loop free to renew the lease while a synchronous
            # verifier runs. A thread cannot be force-killed on timeout; target
            # traffic still needs a lease-checked relay boundary.
            execution = asyncio.create_task(asyncio.to_thread(registration.execute, lease, candidate))
        heartbeat = asyncio.create_task(self._heartbeat_loop(lease))
        try:
            done, _ = await asyncio.wait(
                (execution, heartbeat), timeout=lease.ticket.timeout_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if heartbeat in done:
                heartbeat.result()
                raise LeaseLost("verifier heartbeat loop stopped unexpectedly")
            if execution not in done:
                raise TimeoutError("verifier exceeded per-ticket wall-clock limit")
            result = execution.result()
            if inspect.isawaitable(result):
                raise TypeError("synchronous verifier returned an awaitable; register an async callable")
        finally:
            for task in (execution, heartbeat):
                if not task.done():
                    task.cancel()
            await asyncio.gather(execution, heartbeat, return_exceptions=True)

    async def _heartbeat_loop(self, lease: Lease) -> None:
        ttl = max(self.lease_seconds, lease.ticket.timeout_seconds + 5)
        interval = min(10.0, ttl / 3)
        last_heartbeat = time.monotonic()
        while True:
            await asyncio.sleep(min(1.0, interval))
            if await self.store.stop_requested():
                raise LeaseLost("engagement stopped during verification")
            if time.monotonic() - last_heartbeat < interval:
                continue
            try:
                owned = await self.store.heartbeat(lease, ttl)
            except Exception as exc:
                raise LeaseLost("could not confirm verifier lease ownership") from exc
            if not owned:
                raise LeaseLost("verifier lease ownership lost")
            last_heartbeat = time.monotonic()
