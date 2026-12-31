"""Disposable controller for a real one-shot RPC worker container test.

The host test acts only as the Docker launcher: the relay container keeps the
canonical lease, database, artifact key, persona secret, and RPC authority.
The temporary job file contains a short-lived lease capability, not a target
credential. This lab does not use a production digest-pinned image.
"""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
import time
from uuid import uuid4

from .auth_discovery import AuthPlan, ObservedProtectedObject, derive_observed_objects, discovery_seed
from .authz_assessment import ProtectedAccessExpectation
from .authz_verifier import build_observed_read_verifier_ticket
from .authz_worker import build_observed_read_ticket
from .contracts import EngagementPolicy
from .coordination import Lease, WorkerResult
from .egress_proxy import EgressLimits, start_egress_proxy
from .heldout_runner import _all_ticket_ids
from .heldout_target import TestAccount
from .isolated_coordination import IsolationUnavailable, RpcTicketModes, _result_from_wire
from .isolated_heldout_runtime import BASE, _target_ip
from .isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from .isolated_verifier_controller import IsolatedObservedReadVerifier
from .observed_json_path import ObservedJsonPathController
from .isolated_worker_lab import _BridgeServer, _bridge_type
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, migrate
from .verifier_followup import FollowupState, VerifierFollowupController, VerifierRegistration


def _publish_private_file(path: Path, data: bytes) -> None:
    """Publish a complete 0600 job/result only after its bytes are synced.

    The other side polls for the final filename. Creating that name before the
    write finishes lets a worker consume an empty or partial RPC envelope.
    """

    if path.exists():
        raise FileExistsError(path)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            raise FileExistsError(path)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _dispatch_lease(
    authority: LeaseRpcAuthority, store: PostgresStore, plan: AuthPlan,
    lease: Lease, output: Path, *, mode: str,
    descriptor: ObservedProtectedObject | None = None, index: int | None = None,
    candidate=None,
) -> WorkerResult:
    persona = lease.ticket.mission.persona
    if mode == "observed_read_verifier":
        if descriptor is None or candidate is None:
            raise IsolationUnavailable("Verifier job needs its exact candidate and route")
        token = authority.register_verifier(
            lease, plan=plan, descriptor=descriptor, candidate=candidate,
        )
    else:
        token = authority.register(
            lease, mode=mode, password=plan.password_for_persona(persona),
            tenant=plan.tenant_by_persona[persona], login_url=plan.login_url,
            identity_url=plan.identity_url, auth_mode=plan.mode,
            form_recipe=getattr(plan, "form_recipe", None), descriptor=descriptor,
        )
    canonical = json.dumps(lease.ticket.mission.to_record(), sort_keys=True,
                           separators=(",", ":")).encode()
    envelope = {
        "protocol": "swarm-rpc-worker-v1", "ticket_id": lease.ticket.id,
        "lease_id": lease.lease_id, "mode": mode, "capability": token,
        "mission_sha256": hashlib.sha256(canonical).hexdigest(),
    }
    suffix = "" if index is None else f"-{index:03d}"
    job = output / f"job{suffix}.json"
    result_file = output / f"worker-result{suffix}.txt"
    try:
        _publish_private_file(job, (json.dumps(envelope, sort_keys=True) + "\n").encode())
        print("ISOLATED_RPC_JOB_READY " + json.dumps({
            "index": index, "mode": mode,
        }, sort_keys=True), flush=True)
        deadline = time.monotonic() + 75
        while not result_file.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        if not result_file.exists():
            raise IsolationUnavailable("Disposable worker result did not arrive")
        if result_file.stat().st_size > 1024 * 1024:
            raise IsolationUnavailable("Disposable worker result exceeded one MiB")
        raw = result_file.read_bytes()
        if store.current_lease_id(lease.ticket.id, lease.ticket.mission) != lease.lease_id:
            raise IsolationUnavailable("Disposable lease expired before result commit")
        result = _result_from_wire(raw, lease, mode=mode)
        if mode != "observed_read_verifier":
            asyncio.run(store.record_result(lease, result))
        return result
    finally:
        authority.revoke(lease.lease_id)
        job.unlink(missing_ok=True)


def main() -> int:
    access = json.loads(Path(os.environ["ISOLATED_ACCESS_PATH"]).read_text())
    accounts = {row["username"]: TestAccount(**row) for row in access["accounts"]}
    full_route = os.environ.get("ISOLATED_FULL_ROUTE") == "1"
    personas = ("owner", "peer") if full_route else ("owner",)
    if not set(personas).issubset(accounts):
        raise IsolationUnavailable("Disposable test personas are required")
    cap = 80 if full_route else 24
    output = Path("/exchange")
    schema = "isolated_rpc_job_" + uuid4().hex
    migrate(os.environ["ISOLATED_DATABASE_URL"], schema)
    artifacts = SecureArtifactStore(
        output / schema / "artifacts",
        key=Path(os.environ["ISOLATED_ARTIFACT_KEY_PATH"]).read_bytes(),
    )
    now = datetime.now(timezone.utc)
    policy = EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(BASE,),
        allowed_personas=(*personas, "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=(f"{_target_ip()}/32",),
        max_requests=cap, max_concurrency=1, allow_mutations=True,
        starts_at=now, ends_at=now + timedelta(seconds=240 if full_route else 120),
    )
    store = PostgresStore(os.environ["ISOLATED_DATABASE_URL"], policy.engagement_id,
                          schema, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    plan = AuthPlan(
        login_url=BASE + "/session", identity_url=BASE + "/api/me",
        tenant_by_persona={persona: accounts[persona].tenant for persona in personas},
        password_for_persona=lambda persona: accounts[persona].password,
    )
    seeds = tuple(discovery_seed(policy, plan, persona) for persona in personas)
    for seed in seeds:
        store.admit_ticket(seed)
    with ExitStack() as stack:
        proxy = stack.enter_context(start_egress_proxy(
            policy,
            EgressLimits(allowed_methods=("GET", "POST"), max_requests=cap,
                         requests_per_second=100.0, burst=cap),
            strict_grants=True,
            ticket_admission=lambda admitted: store.current_lease_id(
                admitted.ticket_id, admitted,
            ) is not None,
            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
        ))
        bridge = _BridgeServer(("0.0.0.0", 8081), _bridge_type(proxy.url))
        bridge_thread = Thread(target=bridge.serve_forever, daemon=True)
        bridge_thread.start()
        stack.callback(lambda: (bridge.shutdown(), bridge.server_close(),
                                bridge_thread.join(timeout=3)))
        authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
        stack.enter_context(LeaseRpcServer(authority))
        if not full_route:
            seed = seeds[0]
            lease = asyncio.run(store.try_lease(seed.id, "isolated-rpc-job", 90))
            if lease is None:
                raise IsolationUnavailable("Disposable discovery ticket could not be leased")
            result = _dispatch_lease(
                authority, store, plan, lease, output, mode="authenticated_discovery",
            )
            print("ISOLATED_RPC_JOB_RESULT " + json.dumps({
                "verdict": result.verdict.value,
                "evidence_count": len(result.evidence_ids),
                "requests_reserved": store.request_usage()[0],
                "new_tickets": len(result.new_tickets),
                "fixture_only": True,
            }, sort_keys=True), flush=True)
        else:
            modes = RpcTicketModes(tuple(seed.id for seed in seeds))
            mode_counts = {"authenticated_discovery": 0, "observed_read": 0,
                           "observed_read_verifier": 0}
            index = 0
            while index < 32:
                ready = asyncio.run(store.list_ready())
                lease = None
                for ticket in ready:
                    if modes.mode_for(ticket.id) != "authenticated_discovery":
                        raise IsolationUnavailable("Unexpected ready worker handler mode")
                    lease = asyncio.run(store.try_lease(ticket.id, "isolated-rpc-job", 90))
                    if lease is not None:
                        break
                if lease is None:
                    break
                result = _dispatch_lease(
                    authority, store, plan, lease, output,
                    mode="authenticated_discovery", index=index,
                )
                modes.register_committed(lease, result, store)
                mode_counts["authenticated_discovery"] += 1
                index += 1
            if index >= 32:
                raise IsolationUnavailable("Disposable discovery exceeded the job cap")
            descriptors = derive_observed_objects(
                store, artifacts.get, _all_ticket_ids(store),
                owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
                policy=policy,
            )
            if not descriptors:
                raise IsolationUnavailable("Disposable discovery produced no accepted observed route")
            selected_reads: dict[str, ObservedProtectedObject] = {}
            read_results: list[WorkerResult] = []
            planner = ObservedJsonPathController(
                store, policy, plan, artifacts,
                lambda digest: str(artifacts.objects / digest), None,
                ProtectedAccessExpectation(**access["protected_access"]),
                owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                peer_persona="peer", peer_tenant=accounts["peer"].tenant,
                max_routes=2,
            )
            decisions, admitted_routes, _count = planner.admit_routes(_all_ticket_ids(store))
            for ticket_id, descriptor in admitted_routes.items():
                used, total = store.request_usage()
                read_ticket = build_observed_read_ticket(policy, plan, descriptor)
                if total - used < read_ticket.mission.request_budget + 10:
                    # Preserve the full read and independent verifier allowance.
                    break
                modes.admit_read(ticket_id, descriptor)
                read_lease = asyncio.run(store.try_lease(ticket_id, "isolated-rpc-hunter", 90))
                if read_lease is None:
                    raise IsolationUnavailable("Evidence-derived read ticket was not ready")
                read_result = _dispatch_lease(
                    authority, store, plan, read_lease, output,
                    mode="observed_read", descriptor=descriptor, index=index,
                )
                read_results.append(read_result)
                selected_reads[ticket_id] = descriptor
                mode_counts["observed_read"] += 1
                index += 1
                if read_result.candidate is not None:
                    break
            if not read_results:
                raise IsolationUnavailable("No observed read fit the remaining request budget")
            adjudicator = IsolatedObservedReadVerifier(
                policy, plan, selected_reads, store, artifacts,
                lambda digest: str(artifacts.objects / digest),
                ProtectedAccessExpectation(**access["protected_access"]),
                None,
            )
            verification_index = index

            def execute_verifier(lease, candidate):
                descriptor = selected_reads[candidate.hunter_ticket_id]
                capture = _dispatch_lease(
                    authority, store, plan, lease, output,
                    mode="observed_read_verifier", descriptor=descriptor,
                    candidate=candidate, index=verification_index,
                )
                adjudicator.finalize_capture(lease, candidate, capture)

            registration = VerifierRegistration(
                key="observed_read_v1",
                worker_id="independent-isolated-observed-read-verifier",
                matches=lambda candidate: candidate.hunter_ticket_id in selected_reads,
                build_ticket=lambda candidate, ticket_id: build_observed_read_verifier_ticket(
                    policy, plan, selected_reads[candidate.hunter_ticket_id],
                    candidate, ticket_id,
                ),
                execute=execute_verifier,
                authorization_basis=ProtectedAccessExpectation(**access["protected_access"]),
            )
            outcomes = asyncio.run(VerifierFollowupController(
                store, (registration,), lease_seconds=90,
            ).run_ready(limit=1))
            mode_counts["observed_read_verifier"] = sum(
                item.verifier_ticket_id is not None for item in outcomes
            )
            print("ISOLATED_RPC_JOB_RESULT " + json.dumps({
                "fixture_only": True, "mode_counts": mode_counts,
                "observed_descriptors": len(descriptors),
                "admission_decisions": [item.disposition.value for item in decisions],
                "read_verdicts": [item.verdict.value for item in read_results],
                "verified_candidates": sum(item.state is FollowupState.VERIFIED for item in outcomes),
                "rejected_proofs": sum(item.state is FollowupState.REJECTED for item in outcomes),
                "verification_states": [item.state.value for item in outcomes],
                "verification_reason_categories": [item.reason.split(":", 1)[0] for item in outcomes],
                "requests_reserved": store.request_usage()[0],
                "request_cap": cap,
            }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
