"""Controller-owned, bounded HTML/JS route follow-up after durable captures.

This is an exact-GET mapping loop, not an exploit planner. HTML links are
advertisements in an observed response; JS literals are inferred routes. A
separate authenticated capture ticket must succeed before either URL becomes
an observed endpoint. No route earns finding or coverage credit here.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
from typing import Callable, Protocol
from urllib.parse import urlsplit

from .auth_discovery import AuthPlan, DiscoveryBlocked
from .contracts import EngagementPolicy, TicketStatus
from .controller_decision_journal import ControllerDecisionJournal, RouteDecisionAttempt
from .coordination import FailureDisposition, Lease, WorkerResult, WorkerVerdict
from .decision_engine import (
    DecisionBatch, DecisionLimits, DecisionState, EvidenceOpportunity,
    EvidenceTier, OpportunityKind, TacticalDecisionEngine,
)
from .html_discovery import (
    ApprovedReadRoute, AuthenticatedResourceCaptureWorker, HtmlDiscoveryStore,
    RouteCandidate, RouteTier, admit_approved_read_route,
    derived_read_ticket, route_candidates_from_capture,
)
from .policy import PolicyEnforcer
from .storage import PostgresStore, StoredTicket


class AutonomousHtmlStore(HtmlDiscoveryStore, Protocol):
    def request_usage(self) -> tuple[int, int]: ...
    def resource_locks_available(self, lock_keys: tuple[str, ...]) -> bool: ...
    async def list_unfinished(self) -> tuple[str, ...]: ...
    async def stop_requested(self) -> str | None: ...
    def route_validation_admissions(self, *, after_event_id: int = 0,
                                    limit: int = 256) -> tuple[dict, ...]: ...


@dataclass(frozen=True, slots=True)
class HtmlLoopLimits:
    max_depth: int = 2
    max_total_tickets: int = 12
    max_new_per_decision: int = 4
    reserve_requests: int = 4

    def __post_init__(self) -> None:
        if (any(isinstance(value, bool) or not isinstance(value, int)
                for value in (self.max_depth, self.max_total_tickets,
                              self.max_new_per_decision, self.reserve_requests))
                or not 1 <= self.max_depth <= 4 or not 2 <= self.max_total_tickets <= 16
                or not 1 <= self.max_new_per_decision <= 8
                or not 0 <= self.reserve_requests <= 100):
            raise ValueError("invalid bounded HTML controller limits")


@dataclass(frozen=True, slots=True)
class RouteAdmission:
    ticket_id: str
    source_ticket_id: str
    exact_url: str
    tier: RouteTier
    depth: int


class AutonomousHtmlRouteController:
    """Re-derive accepted routes after commits and admit bounded exact GETs.

    The registry contains only seeds already admitted by the caller and
    tickets this controller admitted. It is intentionally an engagement-local
    runtime object. Its constructor reconstructs admitted route tickets from
    durable decisions and re-derives each accepted source before dispatch.
    """

    def __init__(
        self, store: AutonomousHtmlStore, artifact_reader: Callable[[str], bytes],
        policy: EngagementPolicy, plan: AuthPlan, seeds: tuple[StoredTicket, ...],
        *, limits: HtmlLoopLimits = HtmlLoopLimits(),
        allowed_path_prefixes: tuple[str, ...] | None = None,
    ) -> None:
        if not seeds or len(seeds) >= limits.max_total_tickets:
            raise ValueError("admitted seed count must leave bounded route capacity")
        enforcer = PolicyEnforcer(policy)
        if len({seed.id for seed in seeds}) != len(seeds):
            raise ValueError("duplicate HTML seeds")
        for seed in seeds:
            enforcer.check_ticket(seed.mission)
            if (seed.mission.persona not in plan.tenant_by_persona
                    or ("GET", seed.mission.target_url) not in seed.mission.request_allowlist
                    or seed.mission.permitted_actions != ("authenticate", "read")
                    or seed.mission.persistent_action):
                raise ValueError("HTML seed must be an exact authenticated read")
        self.store = store
        self.artifact_reader = artifact_reader
        self.policy = policy
        self.plan = plan
        self.limits = limits
        self.allowed_path_prefixes = allowed_path_prefixes
        self.registered: dict[str, tuple[StoredTicket, int]] = {
            seed.id: (seed, 0) for seed in seeds
        }
        self.targets: set[tuple[str, str]] = {
            (seed.mission.persona, seed.mission.target_url) for seed in seeds
        }
        self.admissions: list[RouteAdmission] = []
        self.last_decisions: DecisionBatch | None = None
        self.issues: list[str] = []
        self._lock = asyncio.Lock()
        if type(store) is not PostgresStore:
            raise ValueError("HTML route decisions require a durable PostgreSQL journal")
        self.journal = ControllerDecisionJournal(store, policy)
        self.recover_from_store()

    @staticmethod
    def _opportunity_id(candidate: RouteCandidate) -> str:
        return hashlib.sha256(
            f"route-validation-v1:{candidate.persona}:{candidate.exact_url}:"
            f"{candidate.source_ticket_id}:{candidate.source_artifact_id}".encode()
        ).hexdigest()

    @classmethod
    def _attempt(
        cls, candidate: RouteCandidate, state: str, reason_code: str,
    ) -> RouteDecisionAttempt:
        return RouteDecisionAttempt(
            candidate.source_ticket_id, candidate.source_artifact_id,
            cls._opportunity_id(candidate), state, reason_code,
        )

    async def reconcile(self) -> None:
        """Replay a missed post-commit decision before leasing more work."""

        async with self._lock:
            await self._decide()

    def recover_from_store(self) -> None:
        """Rehydrate exact route tickets, never trusting an in-memory mode map."""

        cursor = 0
        while True:
            page = self.store.route_validation_admissions(
                after_event_id=cursor, limit=256,
            )
            for record in page:
                source_id = record["source_ticket_id"]
                if source_id not in self.registered:
                    raise ValueError("route admission lacks a registered causal source")
                expected_tier = RouteTier(record["tier"])
                reason = ("Validate JS-inferred route" if expected_tier is RouteTier.INFERRED_JS
                          else "Validate HTML-advertised route")
                approved = ApprovedReadRoute(
                    source_id, record["source_artifact_id"],
                    record["ticket"].mission.target_url, reason,
                )
                expected, candidate = derived_read_ticket(
                    self.store, self.artifact_reader, self.policy, self.plan, approved,
                )
                if (candidate.tier is not expected_tier
                        or expected != record["ticket"]):
                    raise ValueError("recovered route differs from accepted raw capture")
                if not self._path_admitted(candidate.exact_url):
                    raise ValueError("recovered route is outside reviewed follow-up prefixes")
                depth = self.registered[source_id][1] + 1
                if depth > self.limits.max_depth or len(self.registered) >= self.limits.max_total_tickets:
                    raise ValueError("recovered route exceeds controller bounds")
                key = (candidate.persona, candidate.exact_url)
                if record["ticket_id"] in self.registered or key in self.targets:
                    raise ValueError("recovered route duplicates a registered ticket or target")
                self.registered[expected.id] = (expected, depth)
                self.targets.add(key)
                self.admissions.append(RouteAdmission(
                    expected.id, source_id, candidate.exact_url, expected_tier, depth,
                ))
                cursor = record["event_id"]
            if len(page) < 256:
                return

    def _path_admitted(self, url: str) -> bool:
        return (self.allowed_path_prefixes is None
                or any(urlsplit(url).path.startswith(prefix)
                       for prefix in self.allowed_path_prefixes))

    async def on_committed_result(self, lease: Lease, _result: WorkerResult) -> None:
        if lease.ticket.id not in self.registered:
            raise ValueError("unregistered HTML ticket reached the controller callback")
        async with self._lock:
            await self._decide()

    async def on_committed_failure(
        self, lease: Lease, _disposition: FailureDisposition,
    ) -> None:
        if lease.ticket.id not in self.registered:
            raise ValueError("unregistered HTML failure reached the controller callback")
        async with self._lock:
            await self._decide()

    async def on_peer_progress(self) -> None:
        """Recheck deferred routes after another isolated mode durably finishes.

        Discovery tickets may still be running when an HTML seed commits. The
        route controller pauses fan-out until unrelated unfinished work drains,
        so the final discovery result or failure must wake that decision.
        """

        async with self._lock:
            await self._decide()

    async def _decide(self) -> None:
        if await self.store.stop_requested():
            return
        if len(self.registered) >= self.limits.max_total_tickets:
            return
        attempts: list[RouteDecisionAttempt] = []

        async def record_attempts() -> None:
            await asyncio.to_thread(self.journal.record_many, tuple(attempts))

        candidates: dict[tuple[str, str], tuple[RouteCandidate, int]] = {}
        for ticket_id, (_ticket, depth) in sorted(
            self.registered.items(), key=lambda item: (item[1][1], item[0]),
        ):
            if depth >= self.limits.max_depth:
                continue
            snapshot = await asyncio.to_thread(
                self.store.planning_snapshot, (ticket_id,), limit=200,
            )
            if (snapshot.engagement_id != self.policy.engagement_id
                    or len(snapshot.tickets) != 1):
                raise ValueError("HTML registry disagrees with durable engagement")
            source = snapshot.tickets[0]
            if source.status is not TicketStatus.OBSERVED:
                continue
            refs = [row.evidence_hash for row in snapshot.captures
                    if row.action_id == "html_target"
                    and row.evidence_hash in source.result_evidence_ids]
            if len(refs) != 1:
                issue = f"{ticket_id}: accepted target capture is missing or ambiguous"
                if issue not in self.issues:
                    self.issues.append(issue)
                attempts.append(RouteDecisionAttempt(
                    ticket_id, None,
                    hashlib.sha256(f"missing-capture:{ticket_id}".encode()).hexdigest(),
                    "SOURCE_INCOMPLETE", "missing_capture",
                ))
                continue
            try:
                projected = await asyncio.to_thread(
                    route_candidates_from_capture, self.store, self.artifact_reader,
                    self.policy, self.plan, ticket_id, refs[0],
                )
            except DiscoveryBlocked as exc:
                issue = f"{ticket_id}: {exc}"
                if issue not in self.issues:
                    self.issues.append(issue)
                attempts.append(RouteDecisionAttempt(
                    ticket_id, refs[0],
                    hashlib.sha256(f"source-blocked:{ticket_id}:{refs[0]}".encode()).hexdigest(),
                    "SOURCE_BLOCKED", "source_validation",
                ))
                continue
            for candidate in projected:
                key = (candidate.persona, candidate.exact_url)
                if key in self.targets or key in candidates:
                    continue
                if not self._path_admitted(candidate.exact_url):
                    attempts.append(self._attempt(candidate, "OUT_OF_SCOPE", "followup_prefix"))
                    continue
                candidates[key] = (candidate, depth + 1)
        if not candidates:
            await record_attempts()
            return

        unfinished = set(await self.store.list_unfinished())
        if not unfinished.issubset(self.registered):
            issue = "another worker mode has unfinished tickets; route fan-out paused"
            if issue not in self.issues:
                self.issues.append(issue)
            attempts.extend(self._attempt(candidate, "WAITING_PEER", "peer_work")
                            for candidate, _depth in candidates.values())
            await record_attempts()
            return
        outstanding = 0
        if unfinished:
            snapshot = await asyncio.to_thread(
                self.store.planning_snapshot, tuple(sorted(unfinished)), limit=200,
            )
            if snapshot.engagement_id != self.policy.engagement_id:
                raise ValueError("pending request projection disagrees with engagement")
            if {item.ticket_id for item in snapshot.tickets} != unfinished:
                raise ValueError("pending request projection omits registered tickets")
            outstanding = sum(
                max(0, item.request_budget - item.requests_reserved)
                for item in snapshot.tickets
            )
        used, cap = await asyncio.to_thread(self.store.request_usage)
        capacity = max(0, min(cap, self.policy.max_requests) - used
                       - outstanding - self.limits.reserve_requests)
        available: list[tuple[RouteCandidate, int]] = []
        for candidate, depth in candidates.values():
            locks = (f"account:{candidate.persona}",)
            if await asyncio.to_thread(self.store.resource_locks_available, locks):
                available.append((candidate, depth))
            else:
                attempts.append(self._attempt(candidate, "WAITING_LOCK", "resource_lock"))
        if not available:
            await record_attempts()
            return  # A later committed sibling result rechecks quarantined locks.

        request_cost = 8 if self.plan.form_recipe and self.plan.form_recipe.preflight_url else 6
        by_opportunity: dict[str, tuple[RouteCandidate, int]] = {}
        opportunities: list[EvidenceOpportunity] = []
        for candidate, depth in available:
            identifier = self._opportunity_id(candidate)
            by_opportunity[identifier] = (candidate, depth)
            is_script = candidate.tier is RouteTier.HTML_ADVERTISED and candidate.exact_url.endswith(".js")
            opportunities.append(EvidenceOpportunity(
                opportunity_id=identifier, kind=OpportunityKind.ROUTE_VALIDATION,
                target_url=candidate.exact_url, persona=candidate.persona,
                evidence_tier=(EvidenceTier.INFERRED if candidate.tier is RouteTier.INFERRED_JS
                               else EvidenceTier.OBSERVED),
                source_artifact_ids=(candidate.source_artifact_id,),
                potential_impact=1, reachability=(2 if candidate.tier is RouteTier.INFERRED_JS else 4),
                information_gain=(5 if is_script else 3),
                estimated_requests=request_cost,
                operational_risk=(2 if candidate.tier is RouteTier.INFERRED_JS else 1),
                prerequisite_ids=(candidate.source_ticket_id,),
                resource_locks=(f"account:{candidate.persona}",),
            ))
        slots = min(self.limits.max_new_per_decision,
                    self.limits.max_total_tickets - len(self.registered))
        decision = TacticalDecisionEngine(
            self.policy, supported_kinds=(OpportunityKind.ROUTE_VALIDATION,),
            limits=DecisionLimits(max_new_tickets=slots, request_capacity=capacity),
        ).decide(opportunities)
        self.last_decisions = decision
        reason_codes = {
            DecisionState.SELECTED: "in_scope",
            DecisionState.INFERRED_ONLY: "inferred_only",
            DecisionState.NO_PROTECTED_EFFECT: "no_protected_effect",
            DecisionState.UNSUPPORTED: "handler_unsupported",
            DecisionState.OUT_OF_SCOPE: "policy_scope",
            DecisionState.ALREADY_ATTEMPTED: "already_attempted",
            DecisionState.BUDGET: "request_budget",
            DecisionState.FANOUT: "fanout_cap",
        }
        attempts.extend(RouteDecisionAttempt(
            selected.opportunity.prerequisite_ids[0],
            selected.opportunity.source_artifact_ids[0],
            selected.opportunity.opportunity_id, selected.state.value,
            reason_codes[selected.state],
        ) for selected in decision.decisions)
        await record_attempts()
        for selected in decision.decisions:
            if selected.state is not DecisionState.SELECTED:
                continue
            candidate, depth = by_opportunity[selected.opportunity.opportunity_id]
            # Re-derive this exact URL from the accepted capture inside the
            # admission call. The URL cannot come from a model or worker claim.
            approval = ApprovedReadRoute(
                candidate.source_ticket_id, candidate.source_artifact_id,
                candidate.exact_url,
                "Validate JS-inferred route" if candidate.tier is RouteTier.INFERRED_JS
                else "Validate HTML-advertised route",
            )
            ticket = await asyncio.to_thread(
                admit_approved_read_route, self.store, self.artifact_reader,
                self.policy, self.plan, approval, decision=selected,
            )
            self.registered[ticket.id] = (ticket, depth)
            self.targets.add((candidate.persona, candidate.exact_url))
            self.admissions.append(RouteAdmission(
                ticket.id, candidate.source_ticket_id, candidate.exact_url,
                candidate.tier, depth,
            ))


class RegisteredHtmlCaptureWorker:
    """Dispatch only tickets enrolled by the autonomous HTML controller."""

    def __init__(self, controller: AutonomousHtmlRouteController,
                 capture: AuthenticatedResourceCaptureWorker) -> None:
        self.controller = controller
        self.capture = capture

    async def execute(self, lease: Lease) -> WorkerResult:
        registered = self.controller.registered.get(lease.ticket.id)
        if registered is None or registered[0].mission != lease.ticket.mission:
            return WorkerResult(lease.ticket.id, WorkerVerdict.BLOCKED,
                                detail="ticket is not registered for HTML capture")
        return await self.capture.execute(lease)
