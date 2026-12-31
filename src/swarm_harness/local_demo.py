"""Runnable, isolated vertical slice with dynamic ticket creation."""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
from threading import RLock
import time
from typing import Callable, Mapping
from uuid import uuid4

from .contracts import CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import DynamicCoordinator, Lease, RunSummary, WorkerResult
from .egress_proxy import EgressLimits, ScopedEgressProxy, start_egress_proxy
from .local_hunter import LocalAuthzHunter, LocalHunterConfig
from .local_planner import (
    LocalBaselineConfig, LocalPersonaBaselineWorker, make_local_baseline_ticket,
    stored_local_authz_ticket,
)
from .local_planning_worker import (
    DeterministicLocalProposalProvider, LocalPlanningWorker, make_local_planner_ticket,
)
from .model_adapter import SuggestionProvider
from .model_wallet import BudgetedRouterHubProvider
from .local_target import start_test_server
from .persona_sessions import PersonaSessionBroker
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor
from .report import render_persisted_local_access_report
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, SessionFreshnessError, StoredTicket, migrate
from .verifier_followup import FollowupState, VerifierFollowupController, VerifierRegistration
from .verification import (
    CrossTenantReadPlan, build_cross_tenant_verifier_mission, verify_cross_tenant_read,
)
from .workflow_worker import LocalWorkflowConfig, LocalWorkflowWorker


_ACTIVE_LEASE_ID: ContextVar[str | None] = ContextVar("local_demo_active_lease_id", default=None)


@dataclass(frozen=True, slots=True)
class LocalDemoResult:
    schema: str
    engagement_id: str
    workflow_ticket_id: str
    baseline_ticket_id: str
    planner_ticket_id: str
    hunt_ticket_id: str
    workflow_status: TicketStatus
    baseline_status: TicketStatus
    planner_status: TicketStatus
    hunt_status: TicketStatus
    candidate_status: CandidateStatus
    workflow_capture_count: int
    workflow_transition_count: int
    egress_forwarded: int
    verifier_egress_forwarded: int
    requests_reserved: int
    request_limit: int
    report_path: Path
    summary: RunSummary


class _WorkerRouter:
    def __init__(
        self, workers: dict[str, object],
        before_execute: Callable[[Lease], None] | None = None,
        after_execute: Callable[[Lease], None] | None = None,
    ):
        self.workers = workers
        self.before_execute = before_execute
        self.after_execute = after_execute

    async def execute(self, lease: Lease) -> WorkerResult:
        context_token = _ACTIVE_LEASE_ID.set(lease.lease_id)
        try:
            if self.before_execute is not None:
                self.before_execute(lease)
            worker = self.workers[lease.ticket.id]
            return await worker.execute(lease)
        finally:
            try:
                if self.after_execute is not None:
                    self.after_execute(lease)
            finally:
                _ACTIVE_LEASE_ID.reset(context_token)


def _write_private_report(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _write_private_key(path: Path, key: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
        handle.flush()
        os.fsync(handle.fileno())


def run_local_demo(
    dsn: str, output_dir: str | Path, schema: str | None = None,
    *, proposal_provider: SuggestionProvider | None = None,
    proposal_provider_factory: Callable[[PostgresStore], SuggestionProvider] | None = None,
    model_budget_usd: Decimal = Decimal("0"),
) -> LocalDemoResult:
    """Use a fresh loopback target and PostgreSQL schema; leave evidence for review."""
    if (proposal_provider is not None and proposal_provider_factory is not None
            or not isinstance(model_budget_usd, Decimal)
            or not model_budget_usd.is_finite()
            or model_budget_usd < 0 or model_budget_usd > Decimal("3")
            or model_budget_usd.as_tuple().exponent < -8
            or (proposal_provider_factory is None) != (model_budget_usd == 0)):
        raise ValueError("A paid local demo requires one budgeted provider factory and finite cap")
    schema = schema or f"demo_{uuid4().hex}"
    migrate(dsn, schema)
    output = Path(output_dir) / schema
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with start_test_server() as target:
        base = target.base_url
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id,
            allowed_origins=(base,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read", "create_canary", "submit_canary", "reason"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=60,
            max_concurrency=2,
            max_model_cost_usd=float(model_budget_usd),
            allow_mutations=True,
        )
        artifact_key = os.urandom(32)
        _write_private_key(output / "artifact-key.bin", artifact_key)
        artifacts = SecureArtifactStore(
            output / "artifacts", key=artifact_key,
            retention_days=policy.artifact_retention_days,
        )
        session_broker = PersonaSessionBroker()
        mapping_mission = MissionTicket(
            engagement_id=engagement_id,
            target_url=f"{base}/api/drafts",
            persona="alice",
            hypothesis="Map authenticated draft workflow and preconditions",
            permitted_tools=("http_executor",),
            permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
            expected_evidence=("raw_http", "identity", "before_after_readback"),
            success_criterion="Observed draft workflow with falsifying control and read-back",
            stop_criterion="Any control disagreement or budget exhaustion",
            request_budget=12,
            request_allowlist=(
                ("POST", base + "/login"),
                ("GET", base + "/api/me"),
                ("GET", base + "/api/projects"),
                ("POST", base + "/api/drafts/draft-1/submit"),
                ("POST", base + "/api/drafts"),
                ("GET", base + "/api/drafts/draft-1"),
            ),
            resource_locks=("account:alice", "draft:draft-1"),
            persistent_action=True,
            priority=10,
        )
        baseline_mission = make_local_baseline_ticket(policy, base)
        planner_mission = make_local_planner_ticket(policy, base, mapping_mission, baseline_mission)
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        selected_provider = (
            proposal_provider_factory(store) if proposal_provider_factory is not None
            else proposal_provider or DeterministicLocalProposalProvider()
        )
        if model_budget_usd > 0 and not isinstance(selected_provider, BudgetedRouterHubProvider):
            raise ValueError("Paid local demo provider must use the shared RouterHub wallet")
        store.admit_engagement(policy)
        store.admit_ticket(StoredTicket.from_mission(mapping_mission, replay_safe=False))
        store.admit_ticket(StoredTicket.from_mission(baseline_mission, replay_safe=False))
        store.admit_ticket(StoredTicket.from_mission(
            planner_mission, replay_safe=False, max_cost_usd=model_budget_usd,
        ))

        def reserve_worker(lease: Lease, _ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            store.reserve_requests(lease, 1, str(uuid4()))

        def record_artifact(lease: Lease, digest: str, byte_count: int) -> None:
            store.record_artifact(
                digest, byte_count, "application/json", str(artifacts.objects / digest), False,
                producer_lease=lease,
            )

        def record_negative_proof(
            lease: Lease, baseline: tuple[str, ...], controls: tuple[str, ...],
            tested: tuple[str, ...],
        ) -> None:
            store.record_negative_proof(
                lease, baseline_artifacts=baseline, control_artifacts=controls,
                tested_artifacts=tested,
            )

        proxy_ref: dict[str, ScopedEgressProxy] = {}
        grant_tokens: dict[tuple[str, str], str] = {}
        grant_lock = RLock()

        def grant_for_ticket(ticket: MissionTicket) -> str:
            lease_id = _ACTIVE_LEASE_ID.get()
            if lease_id is None:
                raise ValueError("HTTP request is not bound to a worker lease")
            with grant_lock:
                try:
                    return grant_tokens[(ticket.ticket_id, lease_id)]
                except KeyError as exc:
                    raise ValueError("Ticket has no active egress grant") from exc

        def executor_factory(
            enforcer: PolicyEnforcer,
            reserve: Callable[[MissionTicket, str, str, str], None],
            auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None],
        ) -> ProxiedHttpExecutor:
            return ProxiedHttpExecutor(
                enforcer, proxy_ref["proxy"], reserve_request=reserve,
                grant_for_ticket=grant_for_ticket,
                auth_guard=auth_guard,
            )

        def before_execute(lease: Lease) -> None:
            if not isinstance(lease.ticket, StoredTicket):
                raise TypeError("Egress grant requires a canonical stored ticket")
            if lease.ticket.id == planner_mission.ticket_id:
                # The planner reads durable local evidence and has no HTTP tool.
                return
            remaining = lease.expires_at_monotonic - time.monotonic()
            if remaining <= 0:
                raise ValueError("Ticket lease expired before egress grant")
            token = proxy_ref["proxy"].issue_grant(
                lease.ticket.mission,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=remaining),
                lease_id=lease.lease_id,
            )
            with grant_lock:
                grant_tokens[(lease.ticket.id, lease.lease_id)] = token

        def after_execute(lease: Lease) -> None:
            with grant_lock:
                token = grant_tokens.pop((lease.ticket.id, lease.lease_id), None)
            if token is not None:
                proxy_ref["proxy"].revoke_grant(token)

        router = _WorkerRouter({}, before_execute, after_execute)
        derived_hunt: tuple[MissionTicket, LocalAuthzHunter, str] | None = None

        def register_hunt(plan, planner_ticket_id: str) -> StoredTicket:
            nonlocal derived_hunt
            mission = replace(plan.mission, prerequisites=(
                *plan.mission.prerequisites, planner_ticket_id,
            ))
            if derived_hunt is not None:
                if derived_hunt[0] != mission:
                    raise ValueError("Repeated discovery changed the derived authz mission")
                return StoredTicket.from_mission(derived_hunt[0])
            hunter = LocalAuthzHunter(
                policy, mission, artifacts,
                LocalHunterConfig(
                    base, target.credentials.bob_password, plan.owner_canary,
                    owner_object_id=plan.owner_project_id,
                ),
                reserve_request=reserve_worker,
                record_artifact=record_artifact,
                record_negative_proof=record_negative_proof,
                session_broker=session_broker,
                executor_factory=executor_factory,
            )
            derived_hunt = (mission, hunter, plan.owner_project_id)
            router.workers[mission.ticket_id] = hunter
            return stored_local_authz_ticket(replace(plan, mission=mission))

        baseline_worker = LocalPersonaBaselineWorker(
            policy, baseline_mission, artifacts,
            LocalBaselineConfig(base, target.credentials.bob_password),
            reserve_request=reserve_worker,
            record_artifact=record_artifact,
            session_broker=session_broker,
            executor_factory=executor_factory,
        )
        router.workers[baseline_mission.ticket_id] = baseline_worker

        planning_worker = LocalPlanningWorker(
            policy, planner_mission, mapping_mission, baseline_mission,
            store, artifacts, selected_provider,
            register_hunt, base,
        )
        router.workers[planner_mission.ticket_id] = planning_worker

        workflow_worker = LocalWorkflowWorker(
            policy, mapping_mission, artifacts,
            LocalWorkflowConfig(base, target.credentials.alice_password),
            reserve_request=reserve_worker,
            record_artifact=record_artifact,
            record_capture=store.record_workflow_capture,
            record_prerequisite=store.record_workflow_prerequisite,
            session_broker=session_broker,
            executor_factory=executor_factory,
        )
        router.workers[mapping_mission.ticket_id] = workflow_worker
        with start_egress_proxy(
            policy,
            EgressLimits(
                allowed_methods=("GET", "POST"), max_requests=policy.max_requests,
                requests_per_second=100, burst=policy.max_requests,
            ),
            strict_grants=True,
            ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
        ) as proxy:
            proxy_ref["proxy"] = proxy
            summary = asyncio.run(DynamicCoordinator(
                store, router, owner="local-controller", max_workers=2,
                max_spend_usd=model_budget_usd, lease_seconds=20,
            ).run_until_idle())
            egress_forwarded = proxy.request_count
        if summary.observed != 2 or summary.planned != 1 or summary.candidates != 1:
            raise RuntimeError(f"Local slice did not produce two observations, plan and candidate: {summary}")
        if derived_hunt is None:
            raise RuntimeError("Mapping produced no evidence-derived hunt ticket")
        hunt_mission, hunter, owner_project_id = derived_hunt
        candidate = hunter.candidate_for(hunt_mission.ticket_id)
        if candidate is None:
            raise RuntimeError("Hunter claimed a candidate without a candidate record")
        store.submit_candidate(candidate, "local-controller")
        plan = CrossTenantReadPlan(
            base_url=base, owner_persona="alice", attacker_persona="bob",
            owner_tenant="tenant-a", attacker_tenant="tenant-b",
            owner_object_id=owner_project_id, attacker_object_id="project-b",
            expected_owner_canary=target.state.alice_canary,
            owner_password=target.credentials.alice_password,
            attacker_password=target.credentials.bob_password,
            wrong_object_id="missing-verifier-control",
        )
        prior_session_fingerprints = {
            plan.owner_persona: store.completed_session_fingerprint(
                mapping_mission.ticket_id, plan.owner_persona, plan.owner_tenant, base,
            ),
            plan.attacker_persona: store.completed_session_fingerprint(
                hunt_mission.ticket_id, plan.attacker_persona, plan.attacker_tenant, base,
            ),
        }
        verifier_state: dict[str, object] = {}

        def execute_local_verifier(verifier_lease: Lease, pending) -> None:
            if pending.candidate_id != candidate.candidate_id:
                raise ValueError("verifier candidate changed")
            verifier_mission = verifier_lease.ticket.mission
            def reserve_verifier(_ticket: MissionTicket, method: str, url: str, _action: str) -> None:
                if (method, url) not in verifier_mission.request_allowlist:
                    raise ValueError("Verifier requested an unadmitted endpoint")
                store.reserve_requests(verifier_lease, 1, str(uuid4()))

            # The independent verifier uses the same policy-checked relay boundary as
            # the hunter. Its three logical persona tickets are locally constructed
            # by verify_cross_tenant_read, while one durable verifier lease owns the
            # union of their exact request set and the relay grant.
            logical_verifier_personas = {
                verifier_mission.ticket_id + "-owner": plan.owner_persona,
                verifier_mission.ticket_id + "-attacker": plan.attacker_persona,
                verifier_mission.ticket_id + "-unauthenticated": "unauthenticated",
            }
            parent_allowlist = set(verifier_mission.request_allowlist)
            try:
                with start_egress_proxy(
                    policy,
                    EgressLimits(
                        allowed_methods=("GET", "POST"), max_requests=verifier_mission.request_budget,
                        requests_per_second=100, burst=verifier_mission.request_budget,
                    ),
                    strict_grants=True,
                    ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                    grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
                ) as verifier_proxy:
                    remaining = verifier_lease.expires_at_monotonic - time.monotonic()
                    if remaining <= 0:
                        raise PolicyBlocked("Verifier lease expired before egress admission")
                    verifier_grant = verifier_proxy.issue_grant(
                        verifier_mission,
                        expires_at=datetime.now(timezone.utc) + timedelta(seconds=remaining),
                        lease_id=verifier_lease.lease_id,
                    )

                    def verifier_grant_for_ticket(ticket: MissionTicket) -> str:
                        if (
                            logical_verifier_personas.get(ticket.ticket_id) != ticket.persona
                            or ticket.engagement_id != verifier_mission.engagement_id
                            or not set(ticket.request_allowlist).issubset(parent_allowlist)
                            or not set(ticket.permitted_actions).issubset(verifier_mission.permitted_actions)
                            or ticket.request_budget > verifier_mission.request_budget
                        ):
                            raise PolicyBlocked("Logical verifier request exceeds the admitted lease")
                        return verifier_grant

                    verifier_transport = ProxiedHttpExecutor(
                        PolicyEnforcer(policy), verifier_proxy,
                        reserve_request=reserve_verifier,
                        grant_for_ticket=verifier_grant_for_ticket,
                    )
                    try:
                        verified = verify_cross_tenant_read(
                            candidate, policy, plan, hunt_mission,
                            verifier_ticket_id=verifier_mission.ticket_id,
                            prior_session_fingerprints=prior_session_fingerprints,
                            transport=verifier_transport,
                        )
                    finally:
                        verifier_proxy.revoke_grant(verifier_grant)
                    verifier_forwarded = verifier_proxy.request_count
            except (PolicyBlocked, OSError, ValueError) as exc:
                raise RuntimeError("Independent verifier egress admission failed") from exc
            refs: dict[str, str] = {}
            for step in verified.steps:
                raw = step.exchange.artifact_bytes()
                digest = artifacts.put(raw)
                record_artifact(verifier_lease, digest, len(raw))
                refs[step.name] = digest
            if verified.status is not CandidateStatus.VERIFIED:
                raise RuntimeError(f"Independent verifier did not establish a fresh proof: {verified.reason}")
            session_refs = {
                name: refs[name] for name in (
                    f"login_{plan.owner_persona}", f"identity_{plan.owner_persona}",
                    f"login_{plan.attacker_persona}", f"identity_{plan.attacker_persona}",
                )
            }
            try:
                store.require_fresh_verifier_sessions(
                    candidate.candidate_id, mapping_mission.ticket_id, verifier_lease,
                    session_refs,
                    owner_persona=plan.owner_persona, owner_tenant=plan.owner_tenant,
                    attacker_persona=plan.attacker_persona, attacker_tenant=plan.attacker_tenant,
                    base_url=base,
                )
            except SessionFreshnessError as exc:
                raise RuntimeError("Independent verifier session freshness was not proven") from exc
            verifier_baseline = tuple(refs[name] for name in ("owner_baseline", "attacker_baseline") if name in refs)
            verifier_proof = tuple(refs[name] for name in ("candidate_read",) if name in refs)
            verifier_controls = tuple(refs[name] for name in (
                "wrong_object_control", "unauthenticated_control", "protected_route_control",
            ) if name in refs)
            run_id = store.record_verification(
                candidate.candidate_id, verifier_lease.owner, verified.status,
                baseline_artifacts=verifier_baseline,
                proof_artifacts=verifier_proof,
                control_artifacts=verifier_controls,
                detail=verified.reason,
                verifier_lease=verifier_lease,
            )
            store.require_fresh_verifier_sessions(
                candidate.candidate_id, mapping_mission.ticket_id, verifier_lease,
                session_refs,
                owner_persona=plan.owner_persona, owner_tenant=plan.owner_tenant,
                attacker_persona=plan.attacker_persona, attacker_tenant=plan.attacker_tenant,
                base_url=base, run_id=run_id,
            )
            verifier_state.update(
                verified=verified, run_id=run_id, refs=refs,
                verifier_baseline=verifier_baseline,
                verifier_proof=verifier_proof,
                verifier_controls=verifier_controls,
                verifier_forwarded=verifier_forwarded,
            )

        registration = VerifierRegistration(
            key="cross_tenant_read_v1",
            worker_id="independent-local-verifier",
            matches=lambda pending: (
                pending.candidate_id == candidate.candidate_id
                and pending.hunter_ticket_id == hunt_mission.ticket_id
                and pending.owner_persona == plan.owner_persona
                and pending.attacker_persona == plan.attacker_persona
            ),
            build_ticket=lambda pending, ticket_id: StoredTicket.from_mission(
                replace(
                    build_cross_tenant_verifier_mission(
                        policy, plan, pending.hunter_ticket.mission, ticket_id=ticket_id,
                    ),
                    idempotency_key=f"verifier:{ticket_id}",
                )
            ),
            execute=execute_local_verifier,
        )
        outcomes = asyncio.run(VerifierFollowupController(
            store, (registration,), lease_seconds=30,
        ).run_ready())
        if len(outcomes) != 1 or outcomes[0].state is not FollowupState.VERIFIED:
            raise RuntimeError(f"Automatic verifier follow-up did not prove the candidate: {outcomes}")
        verified = verifier_state["verified"]
        run_id = verifier_state["run_id"]
        refs = verifier_state["refs"]
        verifier_baseline = verifier_state["verifier_baseline"]
        verifier_proof = verifier_state["verifier_proof"]
        verifier_controls = verifier_state["verifier_controls"]
        verifier_forwarded = verifier_state["verifier_forwarded"]
        egress_forwarded += verifier_forwarded
        for digest in set(
            candidate.baseline_artifacts + candidate.proof_artifacts
            + candidate.control_artifacts + tuple(refs.values())
        ):
            artifacts.label(digest, reference_ids=(f"report:{candidate.candidate_id}",))
        report = render_persisted_local_access_report(
            store, candidate, verified, run_id,
            baseline_artifacts=verifier_baseline,
            proof_artifacts=verifier_proof,
            control_artifacts=verifier_controls,
        )
        report_path = output / "report.md"
        _write_private_report(report_path, report)
        usage, limit = store.request_usage()
        snapshot = workflow_worker.snapshot()
        return LocalDemoResult(
            schema=schema,
            engagement_id=engagement_id,
            workflow_ticket_id=mapping_mission.ticket_id,
            baseline_ticket_id=baseline_mission.ticket_id,
            planner_ticket_id=planner_mission.ticket_id,
            hunt_ticket_id=hunt_mission.ticket_id,
            workflow_status=store.ticket_status(mapping_mission.ticket_id),
            baseline_status=store.ticket_status(baseline_mission.ticket_id),
            planner_status=store.ticket_status(planner_mission.ticket_id),
            hunt_status=store.ticket_status(hunt_mission.ticket_id),
            candidate_status=store.candidate_status(candidate.candidate_id),
            workflow_capture_count=snapshot["capture_count"],
            workflow_transition_count=len(snapshot["state_transitions"]),
            egress_forwarded=egress_forwarded,
            verifier_egress_forwarded=verifier_forwarded,
            requests_reserved=usage,
            request_limit=limit,
            report_path=report_path,
            summary=summary,
        )
