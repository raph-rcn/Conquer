"""Disposable held-out run with discovery/read workers on a relay-only network.

Target truth is mounted only into the target service. The controller receives
accounts and scope, and the worker receives only one persona password through
an active-lease RPC. Independent verification runs in the controller service.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import http.client
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
from threading import Thread
import time
from uuid import uuid4

from .auth_discovery import (
    AuthPlan, ObservedProtectedObject, derive_observed_objects, discovery_seed,
)
from .authz_verifier import ObservedReadVerifier
from .authz_assessment import ProtectedAccessExpectation
from .authz_worker import build_observed_read_ticket
from .contracts import EngagementPolicy
from .coordination import DynamicCoordinator, Lease, RunState, WorkerResult
from .decision_engine import (
    DecisionLimits, EvidenceOpportunity, EvidenceTier, OpportunityKind,
    TacticalDecisionEngine,
)
from .egress_proxy import EgressLimits, start_egress_proxy
from .heldout_runner import _all_ticket_ids, _source_evidence
from .heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase, HeldoutState, TestAccount,
    _handler_type,
)
from .isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from .isolated_rpc_worker import run_worker_service
from .isolated_worker_lab import _BridgeServer, _bridge_type
from .isolated_coordination import IsolationUnavailable, _result_from_wire
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, migrate
from .verifier_followup import FollowupState, VerifierFollowupController


BASE = "http://target:8080"


def _case_from_file(path: Path) -> HeldoutCase:
    row = json.loads(path.read_text())
    row["accounts"] = tuple(TestAccount(**item) for item in row["accounts"])
    row["owner_record_ids"] = tuple(row["owner_record_ids"])
    row["owner_canaries"] = tuple(row["owner_canaries"])
    row["export_behavior"] = ExportBehavior(row["export_behavior"])
    row["approval_behavior"] = ApprovalBehavior(row["approval_behavior"])
    return HeldoutCase(**row)


def run_target() -> None:
    case = _case_from_file(Path(os.environ["ISOLATED_CASE_PATH"]))
    state = HeldoutState(case)
    server = ThreadingHTTPServer(("0.0.0.0", 8080), _handler_type(state))
    server.daemon_threads = True
    print("ISOLATED_HELDOUT_TARGET_READY", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _target_ip() -> str:
    for _ in range(100):
        try:
            rows = socket.getaddrinfo("target", 8080, family=socket.AF_INET,
                                      type=socket.SOCK_STREAM)
            addresses = {row[4][0] for row in rows}
            if len(addresses) != 1:
                raise OSError("target DNS answer is ambiguous")
            address = addresses.pop()
            with socket.create_connection((address, 8080), timeout=0.5):
                return address
        except OSError:
            time.sleep(0.1)
    raise IsolationUnavailable("Disposable target is unavailable from the relay")


def _wait_worker() -> None:
    for _ in range(100):
        try:
            with socket.create_connection(("worker", 8083), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise IsolationUnavailable("Isolated worker service is unavailable")


class TypedDispatchRegistry:
    """Controller-owned worker modes inherited through durable proposer events."""

    def __init__(self, seeds: tuple[str, ...]) -> None:
        self.modes = {ticket_id: "authenticated_discovery" for ticket_id in seeds}

    def mode_for(self, ticket_id: str) -> str:
        try:
            return self.modes[ticket_id]
        except KeyError as exc:
            raise IsolationUnavailable("Ticket has no controller-owned worker mode") from exc

    def register_children(self, parent_id: str, result: WorkerResult) -> None:
        if self.mode_for(parent_id) != "authenticated_discovery":
            if result.new_tickets:
                raise IsolationUnavailable("Non-discovery worker proposed child tickets")
            return
        for child in result.new_tickets:
            if child.id in self.modes and self.modes[child.id] != "authenticated_discovery":
                raise IsolationUnavailable("Child ticket mode conflicts with controller registry")
            self.modes[child.id] = "authenticated_discovery"

    def register_read(self, ticket_id: str) -> None:
        if ticket_id in self.modes:
            raise IsolationUnavailable("Read ticket already has another worker mode")
        self.modes[ticket_id] = "observed_read"

    def recover_children(self, events: tuple[dict, ...] | list[dict]) -> None:
        for event in sorted(events, key=lambda item: item["event_id"]):
            if event["event_type"] != "TICKET_ADMITTED":
                continue
            parent_id = event["payload"].get("proposer_ticket_id")
            if self.modes.get(parent_id) == "authenticated_discovery":
                self.modes[event["ticket_id"]] = "authenticated_discovery"


class RemoteServiceRouter:
    """Coordinator-side worker adapter; target I/O remains inside the relay."""

    def __init__(
        self, authority: LeaseRpcAuthority, plan: AuthPlan,
        registry: TypedDispatchRegistry,
        descriptors: dict[str, ObservedProtectedObject],
    ) -> None:
        self.authority, self.plan, self.registry, self.descriptors = (
            authority, plan, registry, descriptors,
        )

    def _execute_sync(self, lease: Lease, token: str) -> WorkerResult:
        mode = self.registry.mode_for(lease.ticket.id)
        body = json.dumps({
            "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
            "capability": token,
        }, sort_keys=True).encode()
        connection = http.client.HTTPConnection("worker", 8083, timeout=lease.ticket.timeout_seconds)
        try:
            connection.request("POST", "/execute", body=body, headers={
                "Content-Type": "application/json", "Content-Length": str(len(body)),
            })
            response = connection.getresponse()
            raw = response.read(1024 * 1024 + 1)
        finally:
            connection.close()
        if response.status != 200 or len(raw) > 1024 * 1024:
            raise OSError("Isolated worker did not return a bounded result")
        result = _result_from_wire(b"SWARM_WORKER_RESULT_V1 " + raw, lease)
        return result

    async def execute(self, lease: Lease) -> WorkerResult:
        mode = self.registry.mode_for(lease.ticket.id)
        descriptor = self.descriptors.get(lease.ticket.id)
        if mode == "observed_read" and descriptor is None:
            raise IsolationUnavailable("Read ticket lacks controller-selected observed descriptor")
        persona = lease.ticket.mission.persona
        token = self.authority.register(
            lease, mode=mode, password=self.plan.password_for_persona(persona),
            tenant=self.plan.tenant_by_persona[persona],
            login_url=self.plan.login_url, identity_url=self.plan.identity_url,
            auth_mode=self.plan.mode, descriptor=descriptor,
        )
        try:
            return await asyncio.to_thread(self._execute_sync, lease, token)
        finally:
            # asyncio cancellation cannot stop an already running thread. The
            # immediate revoke cuts off all later RPC and one-use grants while
            # that abandoned HTTP call drains or times out.
            self.authority.revoke(lease.lease_id)


def run_controller() -> None:
    window_seconds = float(os.environ.get("ISOLATED_WINDOW_SECONDS", "180"))
    if not 70 <= window_seconds <= 600:
        raise IsolationUnavailable("Disposable window must fit bounded verification")
    started = time.monotonic()
    window_start = datetime.now(timezone.utc)
    window_end = window_start + timedelta(seconds=window_seconds)

    def remaining() -> float:
        return max(0.1, window_seconds - (time.monotonic() - started))

    access_row = json.loads(Path(os.environ["ISOLATED_ACCESS_PATH"]).read_text())
    accounts = tuple(TestAccount(**item) for item in access_row["accounts"])
    account_map = {item.username: item for item in accounts}
    if set(account_map) != {"owner", "peer"}:
        raise IsolationUnavailable("Controller requires exactly two bounded test personas")
    # This disposable isolated path runs only the read technique. It must not
    # manufacture an approval cleanup capability to satisfy the broader
    # held-out runner's TargetAccess type.
    protected_access = ProtectedAccessExpectation(**access_row["protected_access"])
    dsn = os.environ["ISOLATED_DATABASE_URL"]
    schema = "isolated_heldout_" + uuid4().hex
    migrate(dsn, schema)
    key = Path(os.environ["ISOLATED_ARTIFACT_KEY_PATH"]).read_bytes()
    artifacts = SecureArtifactStore(Path("/exchange") / schema / "artifacts", key=key)
    target_ip = _target_ip()
    request_cap = int(os.environ.get("ISOLATED_REQUEST_CAP", "120"))
    policy = EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(BASE,),
        allowed_personas=("owner", "peer", "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=(f"{target_ip}/32",),
        max_requests=request_cap, max_concurrency=2, allow_mutations=True,
        starts_at=window_start, ends_at=window_end,
    )
    store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    plan = AuthPlan(
        login_url=BASE + "/session", identity_url=BASE + "/api/me",
        tenant_by_persona={name: account_map[name].tenant for name in ("owner", "peer")},
        password_for_persona=lambda persona: account_map[persona].password,
    )
    seeds = tuple(discovery_seed(policy, plan, persona) for persona in ("owner", "peer"))
    for ticket in seeds:
        store.admit_ticket(ticket)
    registry = TypedDispatchRegistry(tuple(ticket.id for ticket in seeds))
    registry.recover_children(store.events())
    descriptors_by_hunt: dict[str, ObservedProtectedObject] = {}
    with ExitStack() as stack:
        proxy = stack.enter_context(start_egress_proxy(
            policy,
            EgressLimits(
                allowed_methods=("GET", "POST"), max_requests=request_cap,
                requests_per_second=100.0, burst=request_cap,
            ),
            strict_grants=True,
            ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
        ))
        bridge = _BridgeServer(("0.0.0.0", 8081), _bridge_type(proxy.url))
        thread = Thread(target=bridge.serve_forever, daemon=True)
        thread.start()
        stack.callback(lambda: (bridge.shutdown(), bridge.server_close(), thread.join(timeout=3)))
        authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
        stack.enter_context(LeaseRpcServer(authority))
        _wait_worker()
        router = RemoteServiceRouter(authority, plan, registry, descriptors_by_hunt)

        async def register_committed_children(lease: Lease, result: WorkerResult) -> None:
            registry.register_children(lease.ticket.id, result)

        discovery_summary = asyncio.run(DynamicCoordinator(
            store, router, owner="isolated-discovery", max_workers=2,
            max_spend_usd=Decimal("0"), lease_seconds=90,
            deadline_seconds=remaining(), stop_check_interval_seconds=0.1,
            on_committed_result=register_committed_children,
        ).run_until_idle())
        descriptors = derive_observed_objects(
            store, artifacts.get, _all_ticket_ids(store),
            owner_persona="owner", owner_tenant=account_map["owner"].tenant,
            attacker_persona="peer", attacker_tenant=account_map["peer"].tenant,
            policy=policy,
        )
        used, cap = store.request_usage()
        capacity = max(0, cap - used - 10)
        selected: list[ObservedProtectedObject] = []
        window_deferred = remaining() < 65.0
        read_budget = (build_observed_read_ticket(policy, plan, descriptors[0]).mission.request_budget
                       if descriptors else 0)
        if descriptors and capacity >= read_budget and not window_deferred:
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
                ) for item in descriptors
            )
            decision = TacticalDecisionEngine(
                policy, supported_kinds=(OpportunityKind.CROSS_PERSONA_READ,),
                limits=DecisionLimits(
                    max_new_tickets=min(4, len(opportunities)),
                    request_capacity=capacity,
                ),
            ).decide(opportunities)
            selected_ids = {item.opportunity_id for item in decision.selected}
            selected = [item for item in descriptors if item.owner_candidate_ref in selected_ids]
        for descriptor in selected:
            ticket = build_observed_read_ticket(policy, plan, descriptor)
            store.admit_evidence_derived_ticket(ticket, _source_evidence(store, descriptor))
            registry.register_read(ticket.id)
            descriptors_by_hunt[ticket.id] = descriptor
        if selected:
            hunt_summary = asyncio.run(DynamicCoordinator(
                store, router, owner="isolated-hunter", max_workers=2,
                max_spend_usd=Decimal("0"), lease_seconds=90,
                deadline_seconds=remaining(), stop_check_interval_seconds=0.1,
            ).run_until_idle())
        else:
            hunt_summary = None
        verifier = ObservedReadVerifier(
            policy, plan, descriptors_by_hunt, store, artifacts,
            lambda digest: str(artifacts.objects / digest),
            protected_access,
        )
        verifier_deferred = bool(selected and remaining() < 65.0)
        outcomes = asyncio.run(VerifierFollowupController(
            store, (verifier.registration(),), lease_seconds=90,
        ).run_ready(limit=8)) if selected and not verifier_deferred else ()
    reports = tuple(item.candidate_id for item in outcomes
                    if item.state is FollowupState.VERIFIED)
    untested_observed_routes = len(descriptors) - len(selected)
    result = {
        "fixture_only": True, "isolated_discovery_and_read": True,
        "evaluation_comparable": False,
        "schema": schema, "engagement_id": policy.engagement_id,
        "discovery_state": discovery_summary.state.value,
        "discovery_blocked": discovery_summary.blocked,
        "discovery_incomplete": discovery_summary.incomplete,
        "discovery_retries": discovery_summary.retries,
        "hunt_state": hunt_summary.state.value if hunt_summary else None,
        "observed_descriptors": len(descriptors),
        "selected_reads": len(selected), "verified_reports": len(reports),
        "untested_observed_routes": untested_observed_routes,
        "overall_state": (
            "INCOMPLETE" if untested_observed_routes or window_deferred
            or verifier_deferred or discovery_summary.state.value != "DRAINED"
            or discovery_summary.incomplete or discovery_summary.blocked
            or (hunt_summary is not None and (
                hunt_summary.state.value != "DRAINED"
                or hunt_summary.incomplete or hunt_summary.blocked
            )) or store.list_candidates_ready_for_verification(limit=1)
            else "DRAINED"
        ),
        "window_deferred": window_deferred or verifier_deferred,
        "rejected_proofs": sum(item.state is FollowupState.REJECTED for item in outcomes),
        "requests_reserved": store.request_usage()[0], "request_cap": request_cap,
        "event_types": [item["event_type"] for item in store.events()],
    }
    output = Path("/exchange") / "result.json"
    output.write_text(json.dumps(result, sort_keys=True))
    print("ISOLATED_HELDOUT_RESULT " + json.dumps(result, sort_keys=True), flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("target", "controller", "worker"))
    args = parser.parse_args(argv)
    {"target": run_target, "controller": run_controller,
     "worker": run_worker_service}[args.role]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
