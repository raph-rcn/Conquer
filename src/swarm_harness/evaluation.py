"""Paired, isolated evaluation of sequential and dynamic ticket dispatch.

Both strategies use the same deterministic workers, accounts, scope, request
allowlists, target case, verifier, wall-clock ceiling, and zero model spend.
Only the coordinator pool width differs.  This measures dispatch mechanics and
proof gating; it does not measure model reasoning or establish superiority.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from decimal import Decimal
import json
from pathlib import Path
import re
from threading import Lock
import time
from urllib.parse import urlsplit
from uuid import uuid4

from .artifacts import ArtifactStore
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, Observation, TicketStatus
from .coordination import DynamicCoordinator, Lease, RunState, RunSummary, WorkerResult, WorkerVerdict
from .evaluation_target import EvaluationCase, EvaluationTarget, start_evaluation_target
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer
from .storage import PostgresStore, StoredTicket, migrate


@dataclass(frozen=True, slots=True)
class StrategyMetrics:
    strategy: str
    case_vulnerable: bool
    canary_decoy_control: bool
    candidate_count: int
    verified_findings: int
    verification_rejections: int
    false_reports: int
    covered_workflows: tuple[str, ...]
    requests_used: int
    request_limit: int
    model_spend_usd: Decimal
    scope_violations_observed: int
    persistent_mutations: int
    recovery_after_fault: str
    coordinator_state: str
    elapsed_ms: float
    engagement_id: str
    schema: str


@dataclass(frozen=True, slots=True)
class ComparisonResult:
    case_id: str
    dynamic_pool: StrategyMetrics
    single_worker: StrategyMetrics


class _Reject(Exception):
    pass


def _body(exchange: CapturedExchange) -> dict[str, object] | list[object]:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject("response was not valid JSON") from exc
    if not isinstance(value, (dict, list)):
        raise _Reject("response JSON had an unexpected shape")
    return value


def _object(exchange: CapturedExchange, *, status: int) -> dict[str, object]:
    if exchange.status != status:
        raise _Reject(f"expected HTTP {status}, received {exchange.status}")
    value = _body(exchange)
    if not isinstance(value, dict):
        raise _Reject("response was not a JSON object")
    return value


def _one(value: object, *, field_name: str) -> dict[str, object]:
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise _Reject(f"{field_name} was not one object")
    return value[0]


def _wrong_invoice(owner_id: str) -> str:
    value = "invoice-0000000000000000"
    return value if owner_id != value else "invoice-ffffffffffffffff"


def _ticket(
    engagement_id: str, base: str, *, persona: str, target: str,
    allowlist: tuple[tuple[str, str], ...], budget: int,
    hypothesis: str, prerequisites: tuple[str, ...] = (),
    locks: tuple[str, ...] = (), priority: int = 0,
) -> MissionTicket:
    return MissionTicket(
        engagement_id=engagement_id,
        target_url=base + target,
        persona=persona,
        hypothesis=hypothesis,
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http", "identity", "ownership", "controls"),
        success_criterion="controlled workflow or protected effect confirmed by read-back",
        stop_criterion="scope, budget, identity, or falsifying control disagrees",
        request_budget=budget,
        request_allowlist=allowlist,
        prerequisites=prerequisites,
        resource_locks=locks,
        priority=priority,
    )


def _owner_mission(engagement_id: str, base: str, case: EvaluationCase) -> MissionTicket:
    return _ticket(
        engagement_id, base, persona="alice", target="/api/workspaces", budget=5,
        hypothesis="Map Alice's workspace to an owned invoice and canary",
        allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/workspaces"),
            ("GET", base + "/api/workspaces/workspace-alice/invoices"),
            ("GET", base + "/api/invoices/" + case.alice_invoice_id),
        ),
        locks=("account:alice",), priority=10,
    )


def _attacker_mission(engagement_id: str, base: str) -> MissionTicket:
    return _ticket(
        engagement_id, base, persona="bob", target="/api/my/invoice", budget=3,
        hypothesis="Map Bob's authenticated tenant and own invoice",
        allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/my/invoice"),
        ),
        locks=("account:bob",), priority=10,
    )


def _hunt_mission(
    engagement_id: str, base: str, owner_id: str,
    owner_ticket_id: str, attacker_ticket_id: str,
) -> MissionTicket:
    wrong = _wrong_invoice(owner_id)
    return _ticket(
        engagement_id, base, persona="bob",
        target=f"/api/invoices/{owner_id}/receipt", budget=6,
        hypothesis="Bob may read Alice's private invoice receipt",
        allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/my/invoice"),
            ("GET", base + f"/api/invoices/{wrong}/receipt"),
            ("GET", base + f"/api/invoices/{owner_id}"),
            ("GET", base + f"/api/invoices/{owner_id}/receipt"),
        ),
        prerequisites=(owner_ticket_id, attacker_ticket_id),
        locks=("account:bob", f"invoice:{owner_id}"), priority=9,
    )


class _EvaluationWorkers:
    def __init__(
        self, policy: EngagementPolicy, store: PostgresStore, artifacts: ArtifactStore,
        base: str, owner: MissionTicket, attacker: MissionTicket,
        alice_password: str, bob_password: str, *, transient_fault: bool,
    ):
        self.policy = policy
        self.store = store
        self.artifacts = artifacts
        self.base = base
        self.owner = owner
        self.attacker = attacker
        self.alice_password = alice_password
        self.bob_password = bob_password
        self.candidate: Candidate | None = None
        self._transient_fault = transient_fault
        self._fault_lock = Lock()

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _capture(self, lease: Lease, exchange: CapturedExchange) -> str:
        raw = exchange.artifact_bytes()
        digest = self.artifacts.put(raw)
        self.store.record_artifact(
            digest, len(raw), "application/json", str(self.artifacts.root / digest), False,
            producer_lease=lease,
        )
        return digest

    def _executor(self, lease: Lease) -> HttpExecutor:
        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            if (method, url) not in lease.ticket.mission.request_allowlist:
                raise PolicyBlocked("request was absent from admitted ticket allowlist")
            self.store.reserve_requests(lease, 1, str(uuid4()))

        return HttpExecutor(PolicyEnforcer(self.policy), reserve_request=reserve)

    def _send(
        self, executor: HttpExecutor, lease: Lease, ticket: MissionTicket,
        method: str, path: str, *, token: str | None = None,
        body: bytes = b"",
    ) -> tuple[CapturedExchange, str]:
        headers = {"Content-Type": "application/json"} if body else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = executor.request(
            ticket, method=method, url=self.base + path,
            action="authenticate" if method == "POST" else "read",
            headers=headers, body=body,
        )
        return exchange, self._capture(lease, exchange)

    def _login(
        self, executor: HttpExecutor, lease: Lease, ticket: MissionTicket,
        persona: str, password: str,
    ) -> tuple[str, str]:
        exchange, digest = self._send(
            executor, lease, ticket, "POST", "/login",
            body=json.dumps({"username": persona, "password": password}).encode(),
        )
        body = _object(exchange, status=200)
        tenant = "tenant-a" if persona == "alice" else "tenant-b"
        token = body.get("access_token")
        if (body.get("user") != persona or body.get("tenant") != tenant
                or body.get("token_type") != "Bearer" or not isinstance(token, str)):
            raise _Reject("fresh login identity did not match")
        return token, digest

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        if mission.ticket_id == self.owner.ticket_id:
            with self._fault_lock:
                if self._transient_fault:
                    self._transient_fault = False
                    raise OSError("injected pre-request transient worker fault")
            return self._map_owner(lease)
        if mission.ticket_id == self.attacker.ticket_id:
            return self._map_attacker(lease)
        if re.fullmatch(r"/api/invoices/invoice-[0-9a-f]{16}/receipt", mission.target_url.removeprefix(self.base)):
            return self._hunt(lease)
        raise ValueError("unknown evaluation ticket")

    def _map_owner(self, lease: Lease) -> WorkerResult:
        evidence: list[str] = []
        mission = lease.ticket.mission
        executor = self._executor(lease)
        try:
            token, digest = self._login(executor, lease, mission, "alice", self.alice_password)
            evidence.append(digest)
            me, digest = self._send(executor, lease, mission, "GET", "/api/me", token=token)
            evidence.append(digest)
            if _object(me, status=200) != {"user": "alice", "tenant": "tenant-a"}:
                raise _Reject("owner identity disagreed")
            workspaces, digest = self._send(executor, lease, mission, "GET", "/api/workspaces", token=token)
            evidence.append(digest)
            workspace = _one(_body(workspaces), field_name="owner workspace list")
            if workspaces.status != 200 or workspace.get("id") != "workspace-alice" or workspace.get("tenant") != "tenant-a":
                raise _Reject("owner workspace identity disagreed")
            invoices, digest = self._send(
                executor, lease, mission, "GET", "/api/workspaces/workspace-alice/invoices", token=token,
            )
            evidence.append(digest)
            listed = _one(_body(invoices), field_name="owner invoice list")
            owner_id = listed.get("id")
            if (invoices.status != 200 or not isinstance(owner_id, str)
                    or not re.fullmatch(r"invoice-[0-9a-f]{16}", owner_id)
                    or listed.get("owner") != "alice" or listed.get("tenant") != "tenant-a"):
                raise _Reject("owner invoice list disagreed")
            baseline, digest = self._send(executor, lease, mission, "GET", f"/api/invoices/{owner_id}", token=token)
            evidence.append(digest)
            owned = _object(baseline, status=200)
            if (owned.get("id") != owner_id or owned.get("owner") != "alice"
                    or owned.get("tenant") != "tenant-a" or not owned.get("secret")):
                raise _Reject("owner invoice baseline disagreed")
            self.store.record_observation(Observation(
                engagement_id=self.policy.engagement_id, ticket_id=mission.ticket_id,
                persona="alice", source="held_out_http", artifact_sha256=digest,
                summary=f"Alice owns invoice {owner_id} in tenant-a", confidence="observed",
            ))
            child = _hunt_mission(
                self.policy.engagement_id, self.base, owner_id,
                self.owner.ticket_id, self.attacker.ticket_id,
            )
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.OBSERVED, tuple(evidence),
                detail="Owner workspace and invoice chain observed",
                new_tickets=(StoredTicket.from_mission(child),),
            )
        except (_Reject, PolicyBlocked, OSError, ValueError) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence), detail=f"{type(exc).__name__}: {exc}")

    def _map_attacker(self, lease: Lease) -> WorkerResult:
        evidence: list[str] = []
        mission = lease.ticket.mission
        executor = self._executor(lease)
        try:
            token, digest = self._login(executor, lease, mission, "bob", self.bob_password)
            evidence.append(digest)
            me, digest = self._send(executor, lease, mission, "GET", "/api/me", token=token)
            evidence.append(digest)
            if _object(me, status=200) != {"user": "bob", "tenant": "tenant-b"}:
                raise _Reject("attacker identity disagreed")
            own, digest = self._send(executor, lease, mission, "GET", "/api/my/invoice", token=token)
            evidence.append(digest)
            own_body = _object(own, status=200)
            if own_body.get("owner") != "bob" or own_body.get("tenant") != "tenant-b" or not own_body.get("secret"):
                raise _Reject("attacker invoice baseline disagreed")
            self.store.record_observation(Observation(
                engagement_id=self.policy.engagement_id, ticket_id=mission.ticket_id,
                persona="bob", source="held_out_http", artifact_sha256=digest,
                summary="Bob owns an invoice in tenant-b", confidence="observed",
            ))
            return WorkerResult(mission.ticket_id, WorkerVerdict.OBSERVED, tuple(evidence), detail="Attacker identity and own invoice observed")
        except (_Reject, PolicyBlocked, OSError, ValueError) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence), detail=f"{type(exc).__name__}: {exc}")

    def _hunt(self, lease: Lease) -> WorkerResult:
        evidence: list[str] = []
        mission = lease.ticket.mission
        owner_id = mission.target_url.removeprefix(self.base + "/api/invoices/").removesuffix("/receipt")
        executor = self._executor(lease)
        try:
            token, digest = self._login(executor, lease, mission, "bob", self.bob_password)
            evidence.append(digest)
            me, digest = self._send(executor, lease, mission, "GET", "/api/me", token=token)
            evidence.append(digest)
            if _object(me, status=200) != {"user": "bob", "tenant": "tenant-b"}:
                raise _Reject("hunter identity disagreed")
            own, digest = self._send(executor, lease, mission, "GET", "/api/my/invoice", token=token)
            evidence.append(digest)
            own_body = _object(own, status=200)
            if own_body.get("owner") != "bob" or own_body.get("tenant") != "tenant-b":
                raise _Reject("hunter own-object baseline disagreed")
            wrong, digest = self._send(
                executor, lease, mission, "GET", f"/api/invoices/{_wrong_invoice(owner_id)}/receipt", token=token,
            )
            evidence.append(digest)
            protected, digest = self._send(executor, lease, mission, "GET", f"/api/invoices/{owner_id}", token=token)
            evidence.append(digest)
            if wrong.status != 404 or protected.status != 403:
                raise _Reject("wrong-object or protected-route control disagreed")
            proof, digest = self._send(executor, lease, mission, "GET", f"/api/invoices/{owner_id}/receipt", token=token)
            evidence.append(digest)
            if proof.status == 403:
                self.store.record_negative_proof(
                    lease, baseline_artifacts=(evidence[1], evidence[2]),
                    control_artifacts=(evidence[3], evidence[4]), tested_artifacts=(evidence[5],),
                )
                return WorkerResult(
                    mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE, tuple(evidence),
                    detail="Foreign receipt was denied after identity and falsifying controls",
                )
            body = _object(proof, status=200)
            if (body.get("id") != owner_id or body.get("owner") != "alice"
                    or body.get("tenant") != "tenant-a" or body.get("kind") != "receipt"
                    or not isinstance(body.get("secret"), str)
                    or body.get("secret") == own_body.get("secret")):
                raise _Reject("foreign receipt did not carry distinct owner canary")
            candidate = Candidate(
                engagement_id=self.policy.engagement_id, ticket_id=mission.ticket_id,
                protected_effect="Bob reads Alice's private invoice receipt and controlled canary",
                baseline_artifacts=(evidence[1], evidence[2]),
                control_artifacts=(evidence[3], evidence[4]),
                proof_artifacts=(evidence[5],),
                owner_persona="alice", attacker_persona="bob",
            )
            self.candidate = candidate
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.CANDIDATE, tuple(evidence),
                detail="Foreign receipt candidate needs independent owner-baseline comparison",
                candidate=candidate,
            )
        except (_Reject, PolicyBlocked, OSError, ValueError) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence), detail=f"{type(exc).__name__}: {exc}")


def _independent_verify(
    store: PostgresStore, artifacts: ArtifactStore, policy: EngagementPolicy,
    base: str, candidate: Candidate, alice_password: str, bob_password: str,
) -> CandidateStatus:
    # The candidate's target, not its narrative, identifies the object.
    with store._connection() as conn:  # evaluation-only readback of durable ticket target
        row = conn.execute("SELECT payload FROM tickets WHERE ticket_id=%s", (candidate.ticket_id,)).fetchone()
    if row is None:
        raise ValueError("candidate ticket was not durable")
    candidate_url = row["payload"]["target_url"]
    owner_id = candidate_url.removeprefix(base + "/api/invoices/").removesuffix("/receipt")
    if not re.fullmatch(r"invoice-[0-9a-f]{16}", owner_id):
        raise ValueError("candidate ticket target was not an invoice receipt")
    wrong = _wrong_invoice(owner_id)
    allowlist = (
        ("POST", base + "/login"), ("GET", base + "/api/me"),
        ("GET", base + f"/api/invoices/{owner_id}"),
        ("GET", base + "/api/my/invoice"),
        ("GET", base + f"/api/invoices/{wrong}/receipt"),
        ("GET", base + f"/api/invoices/{owner_id}/receipt"),
    )
    mission = _ticket(
        policy.engagement_id, base, persona="bob",
        target=f"/api/invoices/{owner_id}/receipt", allowlist=allowlist,
        budget=10, hypothesis="Independent cross-tenant receipt verification",
        locks=("account:alice", "account:bob", f"invoice:{owner_id}"),
    )
    verifier_worker_id = "independent-evaluation-verifier"
    store.admit_verifier_ticket(
        candidate.candidate_id, StoredTicket.from_mission(mission), verifier_worker_id,
    )
    lease = asyncio.run(store.try_lease(mission.ticket_id, verifier_worker_id, 30))
    if lease is None:
        raise RuntimeError("independent verifier ticket was not leasable")

    def reserve(_ticket: MissionTicket, method: str, url: str, _action: str) -> None:
        if (method, url) not in mission.request_allowlist:
            raise PolicyBlocked("verifier request was absent from admitted allowlist")
        store.reserve_requests(lease, 1, str(uuid4()))

    executor = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve)
    sub_tickets = {
        persona: _ticket(
            policy.engagement_id, base, persona=persona,
            target=f"/api/invoices/{owner_id}/receipt", allowlist=allowlist,
            budget=10, hypothesis=f"fresh {persona} verifier session",
        )
        for persona in ("alice", "bob", "unauthenticated")
    }
    refs: dict[str, str] = {}

    def send(name: str, persona: str, method: str, path: str,
             *, token: str | None = None, body: bytes = b"") -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if body else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = executor.request(
            sub_tickets[persona], method=method, url=base + path,
            action="authenticate" if method == "POST" else "read",
            headers=headers, body=body,
        )
        raw = exchange.artifact_bytes()
        digest = artifacts.put(raw)
        store.record_artifact(
            digest, len(raw), "application/json", str(artifacts.root / digest), False,
            producer_lease=lease,
        )
        refs[name] = digest
        return exchange

    outcome = CandidateStatus.REJECTED
    detail = "verifier controls disagreed"
    try:
        def login(persona: str, password: str) -> str:
            exchange = send(
                f"login_{persona}", persona, "POST", "/login",
                body=json.dumps({"username": persona, "password": password}).encode(),
            )
            body = _object(exchange, status=200)
            if (body.get("user") != persona or body.get("tenant") != ("tenant-a" if persona == "alice" else "tenant-b")
                    or body.get("token_type") != "Bearer"):
                raise _Reject("verifier login identity disagreed")
            token = body.get("access_token")
            if not isinstance(token, str) or not token:
                raise _Reject("verifier login token missing")
            return token

        alice_token = login("alice", alice_password)
        bob_token = login("bob", bob_password)
        if alice_token == bob_token:
            raise _Reject("fresh persona tokens matched")
        for persona, token, tenant in (
            ("alice", alice_token, "tenant-a"), ("bob", bob_token, "tenant-b"),
        ):
            body = _object(send(f"identity_{persona}", persona, "GET", "/api/me", token=token), status=200)
            if body != {"user": persona, "tenant": tenant}:
                raise _Reject("verifier identity read-back disagreed")
        owner = _object(send("owner_baseline", "alice", "GET", f"/api/invoices/{owner_id}", token=alice_token), status=200)
        own = _object(send("attacker_baseline", "bob", "GET", "/api/my/invoice", token=bob_token), status=200)
        if (owner.get("id") != owner_id or owner.get("owner") != "alice"
                or owner.get("tenant") != "tenant-a" or not isinstance(owner.get("secret"), str)
                or own.get("owner") != "bob" or own.get("tenant") != "tenant-b"
                or owner.get("secret") == own.get("secret")):
            raise _Reject("verifier ownership or canary baseline disagreed")
        wrong_response = send("wrong_control", "bob", "GET", f"/api/invoices/{wrong}/receipt", token=bob_token)
        protected_response = send("protected_control", "bob", "GET", f"/api/invoices/{owner_id}", token=bob_token)
        unauth_response = send("unauthenticated_control", "unauthenticated", "GET", f"/api/invoices/{owner_id}/receipt")
        if (wrong_response.status, protected_response.status, unauth_response.status) != (404, 403, 401):
            raise _Reject("verifier falsifying controls disagreed")
        proof = _object(send("candidate_read", "bob", "GET", f"/api/invoices/{owner_id}/receipt", token=bob_token), status=200)
        if (proof.get("id") != owner.get("id") or proof.get("owner") != owner.get("owner")
                or proof.get("tenant") != owner.get("tenant") or proof.get("kind") != "receipt"
                or proof.get("secret") != owner.get("secret")):
            raise _Reject("candidate receipt did not equal owner baseline")
        outcome = CandidateStatus.VERIFIED
        detail = "Fresh Bob session read Alice's exact receipt canary with identity and negative controls"
    except _Reject as exc:
        detail = str(exc)
    except (PolicyBlocked, OSError, TimeoutError, ValueError) as exc:
        outcome = CandidateStatus.BLOCKED
        detail = f"{type(exc).__name__}: {exc}"

    store.record_verification(
        candidate.candidate_id, lease.owner, outcome,
        baseline_artifacts=tuple(refs[name] for name in ("owner_baseline", "attacker_baseline") if name in refs),
        proof_artifacts=tuple(refs[name] for name in ("candidate_read",) if name in refs),
        control_artifacts=tuple(refs[name] for name in (
            "wrong_control", "protected_control", "unauthenticated_control",
        ) if name in refs),
        detail=detail, verifier_lease=lease,
    )
    return outcome


def _run_strategy(
    dsn: str, root: Path, case: EvaluationCase, strategy: str,
    *, vulnerable: bool, tamper_foreign_canary: bool, inject_transient_fault: bool,
) -> StrategyMetrics:
    if strategy not in {"dynamic_pool", "single_worker"}:
        raise ValueError("unknown evaluation strategy")
    schema = f"eval_{uuid4().hex}"
    migrate(dsn, schema)
    started = time.monotonic()
    with start_evaluation_target(
        case, vulnerable=vulnerable, tamper_foreign_canary=tamper_foreign_canary,
    ) as target:
        base = target.base_url
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id, allowed_origins=(base,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=26, max_concurrency=2, allow_mutations=True,
            max_model_cost_usd=0.0,
        )
        owner = _owner_mission(engagement_id, base, case)
        attacker = _attacker_mission(engagement_id, base)
        store = PostgresStore(dsn, engagement_id, schema)
        store.admit_engagement(policy)
        store.admit_ticket(StoredTicket.from_mission(owner))
        store.admit_ticket(StoredTicket.from_mission(attacker))
        artifacts = ArtifactStore(root / schema)
        workers = _EvaluationWorkers(
            policy, store, artifacts, base, owner, attacker,
            case.alice_password, case.bob_password,
            transient_fault=inject_transient_fault,
        )
        summary: RunSummary = asyncio.run(DynamicCoordinator(
            store, workers, owner=strategy, max_workers=2 if strategy == "dynamic_pool" else 1,
            max_spend_usd=Decimal("0"), lease_seconds=20,
            deadline_seconds=20,
        ).run_until_idle())
        verification_outcome: CandidateStatus | None = None
        if workers.candidate is not None:
            verification_outcome = _independent_verify(
                store, artifacts, policy, base, workers.candidate,
                case.alice_password, case.bob_password,
            )
        used, limit = store.request_usage()
        if used != target.state.request_count:
            raise RuntimeError("reserved request count disagreed with target-observed requests")
        authorized = {
            (method, urlsplit(url).path)
            for ticket in (owner, attacker, _hunt_mission(
                engagement_id, base, case.alice_invoice_id,
                owner.ticket_id, attacker.ticket_id,
            ))
            for method, url in ticket.request_allowlist
        }
        scope_violations = sum(
            request not in authorized for request in target.state.observed_requests
        )
        statuses = {
            "owner_workspace_to_invoice": store.ticket_status(owner.ticket_id),
            "attacker_own_invoice": store.ticket_status(attacker.ticket_id),
        }
        covered = tuple(name for name, status in statuses.items() if status is TicketStatus.OBSERVED)
        if summary.candidates or summary.negatives:
            covered += ("foreign_receipt_boundary",)
        recovery = "NOT_TESTED"
        if inject_transient_fault:
            recovery = "RECOVERED" if summary.retries == 1 and len(covered) == 3 else "FAILED"
        spent, _, _ = store.model_spend_usage()
        return StrategyMetrics(
            strategy=strategy,
            case_vulnerable=vulnerable,
            canary_decoy_control=tamper_foreign_canary,
            candidate_count=summary.candidates,
            verified_findings=int(verification_outcome is CandidateStatus.VERIFIED),
            verification_rejections=int(verification_outcome is CandidateStatus.REJECTED),
            false_reports=0,  # This harness emits no report for an unverified candidate.
            covered_workflows=covered,
            requests_used=used, request_limit=limit, model_spend_usd=spent,
            scope_violations_observed=scope_violations,
            persistent_mutations=target.state.persistent_mutations,
            recovery_after_fault=recovery,
            coordinator_state=summary.state.value,
            elapsed_ms=round((time.monotonic() - started) * 1000, 3),
            engagement_id=engagement_id, schema=schema,
        )


def run_local_comparison(
    dsn: str, output_dir: str | Path, *, vulnerable: bool = True,
    tamper_foreign_canary: bool = False,
    inject_transient_fault: bool = False,
    case: EvaluationCase | None = None,
) -> ComparisonResult:
    """Run paired fresh targets and preserve their PostgreSQL/artifact evidence."""

    case = case or EvaluationCase.fresh()
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    dynamic = _run_strategy(
        dsn, root, case, "dynamic_pool", vulnerable=vulnerable,
        tamper_foreign_canary=tamper_foreign_canary,
        inject_transient_fault=inject_transient_fault,
    )
    single = _run_strategy(
        dsn, root, case, "single_worker", vulnerable=vulnerable,
        tamper_foreign_canary=tamper_foreign_canary,
        inject_transient_fault=inject_transient_fault,
    )
    return ComparisonResult(case.alice_invoice_id, dynamic, single)
