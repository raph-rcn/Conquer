"""Local-only dynamic run against a fresh link-discovered held-out target.

The runner receives ``TargetAccess`` only. It never imports evaluator truth or
target state. Discovery, decisions and read tests use durable captures; the
independent verifier runs fresh sessions. This local evaluation process is
not a production-isolated generic worker deployment.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
import time
from typing import Callable, Mapping
from uuid import uuid4

from .auth_discovery import (
    AuthPlan, AuthenticatedLinkDiscoveryWorker, ObservedProtectedObject,
    derive_observed_objects, discovery_seed,
)
from .authz_verifier import ObservedReadVerifier
from .authz_worker import ObservedReadWorker, build_observed_read_ticket
from .approval_cleanup import LocalApprovalCleanupBroker
from .approval_discovery import ObservedApprovalWorkflow, derive_observed_approvals
from .approval_worker import ObservedApprovalWorker, build_approval_ticket
from .approval_verifier import ObservedApprovalVerifier
from .contracts import EngagementPolicy
from .coordination import (
    DynamicCoordinator, FailureDisposition, Lease, RunState, WorkerResult,
    WorkerVerdict,
)
from .decision_engine import (
    DecisionLimits, DecisionState, EvidenceOpportunity, EvidenceTier, OpportunityKind,
    TacticalDecisionEngine,
)
from .egress_proxy import EgressLimits, ScopedEgressProxy, start_egress_proxy
from .heldout_benchmark import RunRecord
from .heldout_target import TargetAccess
from .policy import PolicyBlocked
from .policy import canonical_origin
from .proxied_http import ProxiedHttpExecutor
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, migrate
from .verifier_followup import FollowupState, VerifierFollowupController


def _private_bytes(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _all_ticket_ids(store: PostgresStore, *, cap: int = 64) -> tuple[str, ...]:
    found: list[str] = []
    cursor = None
    while True:
        page = store.list_ticket_ids(after_ticket_id=cursor, limit=min(64, cap + 1))
        found.extend(page)
        if len(found) > cap:
            raise ValueError("discovery exceeded bounded ticket projection")
        if len(page) < min(64, cap + 1):
            return tuple(found)
        cursor = page[-1]


def _source_evidence(
    store: PostgresStore, descriptor: ObservedProtectedObject,
) -> Mapping[str, tuple[str, ...]]:
    refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    snapshot = store.planning_snapshot(descriptor.source_ticket_ids, limit=200)
    source: dict[str, tuple[str, ...]] = {}
    matched: set[str] = set()
    for ticket in snapshot.tickets:
        accepted = tuple(ref for ref in refs if ref in ticket.result_evidence_ids)
        if not accepted:
            raise ValueError("observed source ticket has no selected raw evidence")
        source[ticket.ticket_id] = tuple(dict.fromkeys(accepted))
        matched.update(accepted)
    if matched != set(refs) or set(source) != set(descriptor.source_ticket_ids):
        raise ValueError("observed descriptor source artifact is not in accepted result")
    return source


def _approval_source_evidence(
    store: PostgresStore, descriptor: ObservedApprovalWorkflow,
) -> Mapping[str, tuple[str, ...]]:
    refs = (
        descriptor.owner_queue_ref, descriptor.owner_approval_ref,
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
    )
    snapshot = store.planning_snapshot(descriptor.source_ticket_ids, limit=200)
    source: dict[str, tuple[str, ...]] = {}
    matched: set[str] = set()
    for ticket in snapshot.tickets:
        accepted = tuple(ref for ref in refs if ref in ticket.result_evidence_ids)
        if not accepted:
            raise ValueError("approval source ticket has no selected raw evidence")
        source[ticket.ticket_id] = tuple(dict.fromkeys(accepted))
        matched.update(accepted)
    if matched != set(refs) or set(source) != set(descriptor.source_ticket_ids):
        raise ValueError("approval descriptor is absent from accepted source results")
    return source


class _LeaseRouter:
    def __init__(
        self, store: PostgresStore, policy: EngagementPolicy,
        proxy: ScopedEgressProxy,
        discovery: AuthenticatedLinkDiscoveryWorker,
        discovery_ids: set[str],
        hunts: Mapping[str, ObservedReadWorker | ObservedApprovalWorker],
        *, fault: str | None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.proxy = proxy
        self.discovery = discovery
        self.discovery_ids = discovery_ids
        self.hunts = hunts
        self.fault = fault
        self.failed_once = False
        self.tokens: dict[tuple[str, str], str] = {}

    def factory_for(self, lease: Lease) -> Callable:
        def factory(enforcer, reserve, auth_guard):
            def token_for(ticket):
                if ticket != lease.ticket.mission:
                    raise PolicyBlocked("request ticket differs from active worker lease")
                return self.tokens[(lease.ticket.id, lease.lease_id)]
            return ProxiedHttpExecutor(
                enforcer, self.proxy, reserve_request=reserve,
                grant_for_ticket=token_for, auth_guard=auth_guard,
            )
        return factory

    async def execute(self, lease: Lease) -> WorkerResult:
        if (self.fault == "worker_crash" and not self.failed_once
                and lease.ticket.mission.target_url != self.discovery.plan.identity_url
                and lease.attempt == 1):
            self.failed_once = True
            raise OSError("synthetic pre-request worker crash")
        remaining = lease.expires_at_monotonic - time.monotonic()
        if remaining <= 0:
            raise PolicyBlocked("worker lease expired before egress grant")
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=remaining)
        if self.policy.ends_at is not None:
            expires_at = min(expires_at, self.policy.ends_at)
        if expires_at <= now:
            raise PolicyBlocked("engagement window ended before egress grant")
        token = self.proxy.issue_grant(
            lease.ticket.mission, lease_id=lease.lease_id,
            expires_at=expires_at,
        )
        self.tokens[(lease.ticket.id, lease.lease_id)] = token
        try:
            if lease.ticket.id in self.hunts:
                return await self.hunts[lease.ticket.id].execute(lease)
            if lease.ticket.id not in self.discovery_ids:
                raise PolicyBlocked("ticket has no controller-owned worker mode")
            result = await self.discovery.execute(lease)
            self.discovery_ids.update(child.id for child in result.new_tickets)
            return result
        finally:
            self.tokens.pop((lease.ticket.id, lease.lease_id), None)
            self.proxy.revoke_grant(token)


def run_heldout_access(
    access: TargetAccess, *, dsn: str, output_dir: Path,
    max_workers: int, deadline_seconds: float, request_cap: int,
    model_cap: Decimal, fault: str | None = None,
    auth_plan_factory: Callable[[TargetAccess], AuthPlan] | None = None,
) -> RunRecord:
    """Run one bounded local engagement without target-state or truth access."""

    if (max_workers < 1 or deadline_seconds <= 0 or request_cap < 1
            or model_cap < 0 or fault not in {None, "worker_crash"}):
        raise ValueError("invalid held-out run bounds or fault")
    accounts = {account.username: account for account in access.accounts}
    if "owner" not in accounts or "peer" not in accounts:
        raise ValueError("held-out access needs distinct owner and peer accounts")
    base = access.base_url.rstrip("/")
    schema = "heldout_run_" + uuid4().hex
    migrate(dsn, schema)
    run_dir = Path(output_dir) / schema
    run_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    key = os.urandom(32)
    _private_bytes(run_dir / "artifact-key.bin", key)
    started_at = datetime.now(timezone.utc)
    policy = EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(base,),
        allowed_personas=("owner", "peer", "unauthenticated"),
        allowed_actions=("authenticate", "read", "approve"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=request_cap, max_model_cost_usd=float(model_cap),
        max_concurrency=max_workers, allow_mutations=True,
        ends_at=started_at + timedelta(seconds=deadline_seconds),
    )
    artifacts = SecureArtifactStore(
        run_dir / "artifacts", key=key,
        retention_days=policy.artifact_retention_days,
    )
    store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    plan = (auth_plan_factory(access) if auth_plan_factory is not None else AuthPlan(
        login_url=base + "/session", identity_url=base + "/api/me",
        tenant_by_persona={name: accounts[name].tenant for name in ("owner", "peer")},
        password_for_persona=lambda persona: accounts[persona].password,
    ))
    if (canonical_origin(plan.identity_url) != canonical_origin(base)
            or canonical_origin(plan.login_url) != canonical_origin(base)
            or set(plan.tenant_by_persona) != {"owner", "peer"}):
        raise ValueError("held-out login plan differs from authorized local access")
    seeds = tuple(discovery_seed(policy, plan, persona) for persona in ("owner", "peer"))
    for seed in seeds:
        store.admit_ticket(seed)

    router_ref: dict[str, _LeaseRouter] = {}
    discovery = AuthenticatedLinkDiscoveryWorker(
        policy, plan, artifacts, store,
        executor_for_lease=lambda lease: router_ref["router"].factory_for(lease),
    )
    with start_egress_proxy(
        policy,
        EgressLimits(
            allowed_methods=("GET", "POST"), max_requests=request_cap,
            requests_per_second=100.0, burst=request_cap,
        ),
        strict_grants=True,
        ticket_admission=lambda ticket: store.current_lease_id(
            ticket.ticket_id, ticket,
        ) is not None,
        grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
    ) as proxy:
        discovery_ids = {seed.id for seed in seeds}
        hunts: dict[str, ObservedReadWorker | ObservedApprovalWorker] = {}
        router = _LeaseRouter(store, policy, proxy, discovery, discovery_ids, hunts, fault=fault)
        router_ref["router"] = router
        selected: list[ObservedProtectedObject] = []
        selected_routes: set[tuple[str, str, str, str]] = set()
        selected_approvals: list[ObservedApprovalWorkflow] = []
        selected_approval_routes: set[tuple[str, str]] = set()
        decision_lock = asyncio.Lock()

        async def react_to_committed_result(
            lease: Lease, result: WorkerResult | None,
        ) -> None:
            terminal_failure = result is None
            discovery_committed = (
                result is not None and result.verdict is WorkerVerdict.OBSERVED
                and lease.ticket.id in discovery_ids
            )
            read_finished = (
                result is not None and lease.ticket.id in hunts
                and isinstance(hunts[lease.ticket.id], ObservedReadWorker)
                and result.verdict in {
                    WorkerVerdict.TESTED_NEGATIVE, WorkerVerdict.BLOCKED,
                    WorkerVerdict.CANDIDATE,
                }
            )
            if not terminal_failure and not discovery_committed and not read_finished:
                return
            async with decision_lock:
                # All inputs are read back from completed, lease-attributed
                # captures. A newly admitted read can execute while unrelated
                # discovery tickets are still active in this same coordinator.
                ids = await asyncio.to_thread(_all_ticket_ids, store)
                descriptors = await asyncio.to_thread(
                    derive_observed_objects, store, artifacts.get, ids,
                    owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                    attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
                    policy=policy,
                )
                remaining, cap = await asyncio.to_thread(store.request_usage)
                # The durable request counter already includes any in-flight
                # read's reservations. Preserve at least ten requests for
                # each pending verifier and one newly selected candidate.
                pending_verifiers = await asyncio.to_thread(
                    store.list_candidates_ready_for_verification, limit=8,
                )
                capacity = max(0, cap - remaining - 10 * (1 + len(pending_verifiers)))
                # The state-changing approval path has a separate cleanup and
                # independent proof allowance. The matched 80-request export
                # case is intentionally too small to claim this second class.
                # This is a strategy bound, not a coverage claim.
                # Defer the irreversible-looking class until the bounded
                # discovery frontier has drained. Read testing can still
                # overlap discovery. An incomplete persistent ticket may
                # quarantine its account lock, so admitting it earlier would
                # suppress unrelated mapping solely due to scheduling order.
                active_discovery = bool(
                    set(await store.list_unfinished()) & discovery_ids
                )
                if (cap >= 120 and not selected_approvals and not active_discovery
                        and not terminal_failure):
                    approvals = await asyncio.to_thread(
                        derive_observed_approvals, store, artifacts.get, ids,
                        policy=policy, expectation=access.approval_access,
                        owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                        attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
                    )
                    approval_available = [item for item in approvals if (
                        item.approval_id, item.decision_url,
                    ) not in selected_approval_routes and await asyncio.to_thread(
                        store.resource_locks_available,
                        (f"account:{item.attacker_persona}",
                         f"approval:{item.approval_id}"),
                    )]
                    # Preserve one read verifier, one approval verifier and
                    # ten discovery requests before admitting a persistent
                    # action. The 12-request ticket includes private cleanup.
                    # A selected read may still consume its full session
                    # reacquisition budget before its independent verifier.
                    pending_read_allowance = sum(
                        build_observed_read_ticket(policy, plan, item).mission.request_budget + 10
                        for item in selected
                    )
                    approval_capacity = max(
                        0, cap - remaining - 10 - 17 - 10 - pending_read_allowance,
                    )
                    if approval_available and approval_capacity >= 12:
                        approval_opportunities = tuple(EvidenceOpportunity(
                            opportunity_id=item.owner_approval_ref,
                            kind=OpportunityKind.WORKFLOW_GATE,
                            target_url=item.decision_url,
                            persona=item.attacker_persona,
                            evidence_tier=EvidenceTier.OBSERVED,
                            source_artifact_ids=(
                                item.owner_queue_ref, item.owner_approval_ref,
                                item.owner_identity_ref, item.attacker_identity_ref,
                            ),
                            potential_impact=5, reachability=4,
                            information_gain=5, estimated_requests=12,
                            operational_risk=2,
                            prerequisite_ids=item.source_ticket_ids,
                            resource_locks=(f"account:{item.attacker_persona}",
                                            f"approval:{item.approval_id}"),
                        ) for item in approval_available)
                        approval_decision = TacticalDecisionEngine(
                            policy, supported_kinds=(OpportunityKind.WORKFLOW_GATE,),
                            limits=DecisionLimits(max_new_tickets=1,
                                                  request_capacity=approval_capacity),
                        ).decide(approval_opportunities)
                        by_approval_ref = {
                            item.owner_approval_ref: item for item in approval_available
                        }
                        for selected_decision in approval_decision.decisions:
                            if selected_decision.state is not DecisionState.SELECTED:
                                continue
                            descriptor = by_approval_ref[
                                selected_decision.opportunity.opportunity_id
                            ]
                            ticket = build_approval_ticket(policy, plan, descriptor)
                            await asyncio.to_thread(
                                store.admit_evidence_derived_ticket, ticket,
                                _approval_source_evidence(store, descriptor),
                                decision=selected_decision,
                            )
                            cleanup = LocalApprovalCleanupBroker(
                                policy, access.approval_cleanup,
                                descriptor.approval_id, artifacts,
                                lambda digest: str(artifacts.objects / digest), store,
                            )
                            hunts[ticket.id] = ObservedApprovalWorker(
                                policy, plan, descriptor, access.approval_access,
                                artifacts,
                                lambda digest: str(artifacts.objects / digest),
                                store, lambda current: router.factory_for(current),
                                cleanup,
                            )
                            selected_approvals.append(descriptor)
                            selected_approval_routes.add((
                                descriptor.approval_id, descriptor.decision_url,
                            ))
                            break
                # Admission itself does not reserve the future application
                # requests. Keep the approved mutation and verifier's 12+17
                # allowance out of the later read fan-out decision.
                capacity = max(0, cap - remaining - 10 - 29 * len(selected_approvals))
                available = [item for item in descriptors if (
                    item.owner_persona, item.attacker_persona,
                    item.owner_object_id, item.candidate_url,
                ) not in selected_routes and await asyncio.to_thread(
                        store.resource_locks_available,
                        (f"account:{item.attacker_persona}",
                         f"object:{item.owner_object_id}"),
                    )]
                # The failed lease may have left its account or object
                # uncertain. No later result callback may bypass this check.
                # Terminal-failure follow-up also never starts a mutation.
                if not available or len(selected) >= 4:
                    return
                read_budget = build_observed_read_ticket(
                    policy, plan, available[0],
                ).mission.request_budget
                if capacity < read_budget:
                    return
                # The controller scores observed opportunities only. This
                # deterministic local strategy does not claim model planning.
                opportunities = tuple(
                    EvidenceOpportunity(
                        opportunity_id=item.owner_candidate_ref,
                        kind=OpportunityKind.CROSS_PERSONA_READ,
                        target_url=item.candidate_url,
                        persona=item.attacker_persona,
                        evidence_tier=EvidenceTier.OBSERVED,
                        source_artifact_ids=(
                            item.owner_object_ref, item.owner_candidate_ref,
                            item.attacker_object_ref, item.attacker_candidate_ref,
                        ),
                        potential_impact=5, reachability=4, information_gain=4,
                        estimated_requests=read_budget, operational_risk=1,
                        prerequisite_ids=item.source_ticket_ids,
                        resource_locks=(f"account:{item.attacker_persona}",
                                        f"object:{item.owner_object_id}"),
                    ) for item in available
                )
                decision = TacticalDecisionEngine(
                    policy, supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
                    limits=DecisionLimits(
                        max_new_tickets=min(4 - len(selected), len(opportunities)),
                        request_capacity=capacity,
                    ),
                ).decide(opportunities)
                by_ref = {item.owner_candidate_ref: item for item in available}
                for work_decision in decision.decisions:
                    if work_decision.state is not DecisionState.SELECTED:
                        continue
                    opportunity = work_decision.opportunity
                    descriptor = by_ref[opportunity.opportunity_id]
                    ticket = build_observed_read_ticket(policy, plan, descriptor)
                    await asyncio.to_thread(
                        store.admit_evidence_derived_ticket, ticket,
                        _source_evidence(store, descriptor),
                        decision=work_decision,
                    )
                    hunts[ticket.id] = ObservedReadWorker(
                        policy, plan, descriptor, artifacts,
                        lambda digest: str(artifacts.objects / digest),
                        store, lambda current: router.factory_for(current),
                    )
                    selected.append(descriptor)
                    selected_routes.add((
                        descriptor.owner_persona, descriptor.attacker_persona,
                        descriptor.owner_object_id, descriptor.candidate_url,
                    ))

        async def react_to_committed_failure(
            lease: Lease, disposition: FailureDisposition,
        ) -> None:
            if disposition is FailureDisposition.INCOMPLETE:
                await react_to_committed_result(lease, None)

        summary = asyncio.run(DynamicCoordinator(
            store, router, owner="heldout-autonomous", max_workers=max_workers,
            max_spend_usd=model_cap, lease_seconds=90,
            deadline_seconds=deadline_seconds, stop_check_interval_seconds=0.1,
            on_committed_result=react_to_committed_result,
            on_committed_failure=react_to_committed_failure,
        ).run_until_idle())
        descriptors = derive_observed_objects(
            store, artifacts.get, _all_ticket_ids(store),
            owner_persona="owner", owner_tenant=accounts["owner"].tenant,
            attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
            policy=policy,
        )
        approval_descriptors = derive_observed_approvals(
            store, artifacts.get, _all_ticket_ids(store),
            policy=policy, expectation=access.approval_access,
            owner_persona="owner", owner_tenant=accounts["owner"].tenant,
            attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
        )

    descriptors_by_hunt = {
        build_observed_read_ticket(policy, plan, item).id: item for item in selected
    }
    verifier = ObservedReadVerifier(
        policy, plan, descriptors_by_hunt, store, artifacts,
        lambda digest: str(artifacts.objects / digest),
        access.protected_access,
    )
    approval_by_hunt = {
        build_approval_ticket(policy, plan, item).id: item
        for item in selected_approvals
    }
    approval_verifier = ObservedApprovalVerifier(
        policy, plan, approval_by_hunt, store, artifacts,
        lambda digest: str(artifacts.objects / digest),
        access.approval_access,
        lambda workflow: LocalApprovalCleanupBroker(
            policy, access.approval_cleanup, workflow.approval_id,
            artifacts, lambda digest: str(artifacts.objects / digest), store,
        ),
    )
    verifier_remaining = (policy.ends_at - datetime.now(timezone.utc)).total_seconds()
    # A verifier needs its full admitted ticket timeout plus a small margin.
    # Pending candidates remain pending when the matched window cannot fit it.
    verifier_budget = 65.0
    verifier_deferred_for_window = bool(
        (selected or selected_approvals) and verifier_remaining < verifier_budget
    )
    outcomes = asyncio.run(VerifierFollowupController(
        store, (verifier.registration(), approval_verifier.registration()),
        lease_seconds=90,
    ).run_ready(limit=8)) if (selected or selected_approvals) and not verifier_deferred_for_window else ()
    reports = tuple(item.candidate_id for item in outcomes
                    if item.state is FollowupState.VERIFIED)
    unresolved_candidates = bool(store.list_candidates_ready_for_verification(limit=256))
    untested_observed_routes = any((
        item.owner_persona, item.attacker_persona,
        item.owner_object_id, item.candidate_url,
    ) not in selected_routes for item in descriptors)
    untested_approval_routes = any((
        item.approval_id, item.decision_url,
    ) not in selected_approval_routes for item in approval_descriptors)
    unfinished_followups = any(item.state in {
        FollowupState.UNMATCHED, FollowupState.DEFERRED,
        FollowupState.BLOCKED, FollowupState.INCOMPLETE,
    } for item in outcomes)
    approval_cleanup_debt = store.approval_cleanup_debt()
    state = (
        RunState.DRAINED.value
        if summary.state is RunState.DRAINED
        and summary.incomplete == 0
        and summary.blocked == 0
        and not verifier_deferred_for_window
        and not unresolved_candidates
        and not untested_observed_routes
        and not untested_approval_routes
        and not unfinished_followups
        and approval_cleanup_debt == 0
        else RunState.INCOMPLETE.value
    )
    return RunRecord(
        engagement_id=policy.engagement_id, schema=schema,
        artifact_reader=artifacts.get, coordinator_state=state,
        report_candidate_ids=reports,
        available_tools=("proxied_http",),
    )
