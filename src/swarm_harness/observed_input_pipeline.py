"""Evidence-derived input boundary on a randomized, disposable local target.

Two completed authenticated source tickets supply route and ownership links.
Only their accepted encrypted captures can admit the exact eleven-request
search test. The existing independent input verifier establishes the protected
effect or rejection. This is not arbitrary endpoint or injection discovery.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, replace
from decimal import Decimal
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Mapping
from urllib.parse import urlsplit
from uuid import uuid4

from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter
from .contracts import CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import DynamicCoordinator, FailureDisposition, Lease, RunSummary, WorkerResult, WorkerVerdict
from .decision_engine import (
    DecisionLimits, DecisionState, EvidenceOpportunity, EvidenceTier,
    OpportunityKind, TacticalDecisionEngine,
)
from .http_executor import CapturedExchange
from .input_handling import InputSearchPlan, _urls
from .input_pipeline import (
    InputHunterWorker, _durable_candidate, _verification_refs, _verify_input,
    _write_private, make_input_ticket, render_persisted_input_report,
)
from .observed_input_target import ObservedInputAccess
from .observed_input_contracts import InputBoundaryExpectation
from .policy import PolicyBlocked
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StoredTicket, migrate


_ROUTE = re.compile(r"/api/v4/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+\Z")
_RECORD_ID = re.compile(r"item-[0-9a-f]{12}\Z")


@dataclass(frozen=True, slots=True)
class ObservedInputResult:
    schema: str
    engagement_id: str
    source_ticket_ids: tuple[str, str]
    input_ticket_id: str | None
    input_status: TicketStatus | None
    candidate_status: CandidateStatus | None
    verifier_ticket_id: str | None
    report_path: Path | None
    requests_reserved: int
    request_limit: int
    source_summary: RunSummary
    input_summary: RunSummary | None


def _local_access(access: ObservedInputAccess) -> str:
    parsed = urlsplit(access.base_url)
    try:
        loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        loopback = False
    if (parsed.scheme != "http" or not loopback or not parsed.port
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("observed input runner accepts only a direct loopback fixture")
    if (access.owner_persona, access.attacker_persona) != ("alice", "bob"):
        raise ValueError("local input fixture requires its two authorized personas")
    if access.owner_tenant == access.attacker_tenant:
        raise ValueError("controlled owner and attacker tenants must differ")
    return access.base_url.rstrip("/")


def _source_ticket(policy: EngagementPolicy, base: str, persona: str) -> MissionTicket:
    return MissionTicket(
        engagement_id=policy.engagement_id, target_url=base + "/api/me",
        persona=persona, hypothesis="capture authenticated identity and advertised input links",
        permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
        expected_evidence=("login_exchange", "identity_links"),
        success_criterion="exact persona and tenant read-back with route links",
        stop_criterion="authentication, policy, or identity disagreement",
        request_budget=2,
        request_allowlist=(("POST", base + "/login"), ("GET", base + "/api/me")),
        resource_locks=(f"account:{persona}",), priority=10,
    )


class _SourceWorker:
    def __init__(
        self, policy: EngagementPolicy, access: ObservedInputAccess,
        missions: Mapping[str, MissionTicket], store: PostgresStore,
        artifacts: SecureArtifactStore,
    ) -> None:
        self.policy, self.access = policy, access
        self.missions, self.store, self.artifacts = missions, store, artifacts

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = self.missions.get(lease.ticket.id)
        if mission is None or mission != lease.ticket.mission:
            raise PolicyBlocked("source ticket differs from the leased mapping mission")
        persona = mission.persona
        password = self.access.owner_password if persona == "alice" else self.access.attacker_password
        tenant = self.access.owner_tenant if persona == "alice" else self.access.attacker_tenant
        base = self.access.base_url.rstrip("/")
        saved: list[str] = []

        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            if (ticket != mission or (method, url) not in mission.request_allowlist
                    or action not in mission.permitted_actions):
                raise PolicyBlocked("source request differs from the admitted identity ticket")
            self.store.reserve_requests(lease, 1, str(uuid4()))

        def record(exchange: CapturedExchange) -> None:
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json", str(self.artifacts.objects / digest),
                False, producer_lease=lease,
            )
            saved.append(digest)

        broker = BrokeredHttpAdapter(self.policy, reserve_request=reserve)
        try:
            login = broker.authenticate(
                mission, session_id="input-source-" + str(uuid4()),
                expected_tenant=tenant, password=password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            for exchange in login.exchanges:
                record(exchange)
            broker.close_session(login.key)
            if not login.status.identity_verified:
                raise ValueError("source identity was not verified")
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.OBSERVED, tuple(saved),
                detail="authenticated identity and input links captured; no security test performed",
            )
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                record(exchange)
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.BLOCKED, tuple(saved),
                detail="authenticated source unavailable or identity disagreed",
            )


def _capture(artifacts: SecureArtifactStore, ref: str) -> dict[str, object]:
    try:
        saved = json.loads(artifacts.get(ref))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("observed source capture is unreadable") from exc
    if not isinstance(saved, dict):
        raise ValueError("observed source capture is not an exchange")
    return saved


def _capture_body(saved: dict[str, object]) -> dict[str, object]:
    try:
        body = json.loads(base64.b64decode(saved["response_body_b64"], validate=True))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("observed source response is malformed") from exc
    if not isinstance(body, dict):
        raise ValueError("observed source response is not a JSON object")
    return body


def _fixed_link(value: object, base: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise ValueError("observed input link is not a same-origin path")
    parsed = urlsplit(value)
    if (parsed.query or parsed.fragment or parsed.username or parsed.password
            or not _ROUTE.fullmatch(parsed.path)):
        raise ValueError("observed input link escaped the bounded route shape")
    return base + parsed.path


def _source_identity(
    artifacts: SecureArtifactStore, refs: tuple[str, ...], mission: MissionTicket,
    tenant: str, base: str,
) -> dict[str, object]:
    if len(refs) != 2 or refs[0] == refs[1]:
        raise ValueError("source needs distinct login and identity captures")
    login, identity = (_capture(artifacts, ref) for ref in refs)
    if (login.get("method"), login.get("url"), login.get("status")) != (
        "POST", base + "/login", 200,
    ) or (identity.get("method"), identity.get("url"), identity.get("status")) != (
        "GET", base + "/api/me", 200,
    ):
        raise ValueError("source login or identity route/status disagreed")
    login_body, identity_body = _capture_body(login), _capture_body(identity)
    token = login_body.get("access_token")
    if (login_body.get("user"), login_body.get("tenant"), login_body.get("token_type")) != (
        mission.persona, tenant, "Bearer",
    ) or not isinstance(token, str) or not token:
        raise ValueError("source login persona, tenant, or token disagreed")
    if (identity_body.get("user"), identity_body.get("tenant")) != (mission.persona, tenant):
        raise ValueError("source identity read-back disagreed")
    authorization = [
        value for pair in identity.get("request_headers", ())
        if isinstance(pair, list) and len(pair) == 2
        for name, value in (pair,)
        if isinstance(name, str) and name.lower() == "authorization"
    ]
    if authorization != ["Bearer " + token]:
        raise ValueError("source identity request did not use its fresh login token")
    return identity_body


def _derive_plan(
    store: PostgresStore, artifacts: SecureArtifactStore,
    access: ObservedInputAccess, missions: tuple[MissionTicket, MissionTicket],
) -> tuple[InputSearchPlan, dict[str, tuple[str, ...]]]:
    base = _local_access(access)
    snapshot = store.planning_snapshot(tuple(m.ticket_id for m in missions), limit=40)
    if len(snapshot.tickets) != 2 or snapshot.events_truncated:
        raise ValueError("source snapshot is incomplete")
    source: dict[str, tuple[str, ...]] = {}
    identities: dict[str, dict[str, object]] = {}
    by_id = {mission.ticket_id: mission for mission in missions}
    for ticket in snapshot.tickets:
        mission = by_id[ticket.ticket_id]
        if (ticket.status is not TicketStatus.OBSERVED or ticket.persona != mission.persona
                or ticket.result_evidence_truncated):
            raise ValueError("source ticket did not finish as an observed identity")
        refs = tuple(ticket.result_evidence_ids)
        tenant = access.owner_tenant if mission.persona == "alice" else access.attacker_tenant
        identities[mission.persona] = _source_identity(artifacts, refs, mission, tenant, base)
        source[mission.ticket_id] = refs

    def links(persona: str) -> tuple[str, str, str, str]:
        body = identities[persona]
        linked = body.get("links")
        if not isinstance(linked, dict):
            raise ValueError("identity lacks observed input links")
        record, candidate, protected = (
            linked.get(name) for name in ("record", "candidate_search", "protected_search")
        )
        if not all(isinstance(item, dict) for item in (record, candidate, protected)):
            raise ValueError("identity input link shape is incomplete")
        assert isinstance(record, dict) and isinstance(candidate, dict) and isinstance(protected, dict)
        record_id = record.get("id")
        if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
            raise ValueError("observed record ID is invalid")
        record_href = record.get("href")
        if not isinstance(record_href, str) or not record_href.endswith("/" + record_id):
            raise ValueError("observed record link does not bind its ID")
        prefix = record_href[: -len(record_id) - 1]
        _fixed_link(prefix, base)
        if (candidate.get("parameter"), protected.get("parameter")) != ("q", "q"):
            raise ValueError("observed search parameter differs from the bounded fixture")
        candidate_url = _fixed_link(candidate.get("href"), base)
        protected_url = _fixed_link(protected.get("href"), base)
        if candidate_url == protected_url:
            raise ValueError("candidate and protected search links are identical")
        return record_id, prefix, candidate_url.removeprefix(base), protected_url.removeprefix(base)

    owner_id, owner_prefix, candidate_path, protected_path = links("alice")
    attacker_id, attacker_prefix, attacker_candidate, attacker_protected = links("bob")
    if (owner_prefix, candidate_path, protected_path) != (
        attacker_prefix, attacker_candidate, attacker_protected,
    ) or owner_id == attacker_id:
        raise ValueError("two persona route observations disagree")
    plan = InputSearchPlan(
        base_url=base, owner_persona="alice", attacker_persona="bob",
        owner_tenant=access.owner_tenant, attacker_tenant=access.attacker_tenant,
        owner_record_id=owner_id, attacker_record_id=attacker_id,
        expected_owner_canary=access.expected_owner_canary,
        owner_password=access.owner_password, attacker_password=access.attacker_password,
        candidate_route=candidate_path, protected_route=protected_path,
        record_route_prefix=owner_prefix,
    )
    return plan, source


def _reproduction_command() -> str:
    """Exercise the technique on an unrelated synthetic case for local review."""

    return "\n".join((
        "PYTHONPATH=src python3 - <<'PY'",
        "import os, tempfile",
        "import psycopg",
        "from psycopg import sql",
        "from swarm_harness.contracts import CandidateStatus",
        "from swarm_harness.observed_input_pipeline import run_observed_input_pipeline",
        "from swarm_harness.observed_input_target import (",
        "    InputBoundaryBehavior, ObservedInputCase, start_observed_input_target)",
        "dsn = os.environ['TEST_DATABASE_URL']",
        "with start_observed_input_target(ObservedInputCase.fresh(7, InputBoundaryBehavior.VULNERABLE)) as target:",
        "    with tempfile.TemporaryDirectory() as output:",
        "        result = run_observed_input_pipeline(target.access, dsn=dsn, output_dir=output)",
        "        try:",
        "            assert result.candidate_status == CandidateStatus.VERIFIED",
        "            assert result.report_path and result.report_path.exists()",
        "            print('VERIFIED', result.input_ticket_id, result.requests_reserved)",
        "        finally:",
        "            with psycopg.connect(dsn) as conn:",
        "                conn.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(result.schema)))",
        "PY",
    ))


def run_observed_input_pipeline(
    access: ObservedInputAccess, *, dsn: str, output_dir: str | Path,
    schema: str | None = None,
) -> ObservedInputResult:
    """Admit an exact local input probe from completed identity-link evidence."""

    base = _local_access(access)
    schema = schema or "observed_input_" + uuid4().hex
    migrate(dsn, schema)
    output = Path(output_dir) / schema
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    key = os.urandom(32)
    _write_private(output / "artifact-key.bin", key)
    policy = EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(base,),
        allowed_personas=("alice", "bob", "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=28, max_concurrency=2, allow_mutations=True,
    )
    artifacts = SecureArtifactStore(
        output / "artifacts", key=key, retention_days=policy.artifact_retention_days,
    )
    store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    sources = tuple(_source_ticket(policy, base, persona) for persona in ("alice", "bob"))
    for source in sources:
        store.admit_ticket(StoredTicket.from_mission(
            source, timeout_seconds=30, max_attempts=1, replay_safe=False,
        ))
    source_worker = _SourceWorker(
        policy, access, {source.ticket_id: source for source in sources}, store, artifacts,
    )
    source_summary = asyncio.run(DynamicCoordinator(
        store, source_worker, owner="observed-input-source", max_workers=2,
        max_spend_usd=Decimal("0"), lease_seconds=20,
    ).run_until_idle())
    source_ids = (sources[0].ticket_id, sources[1].ticket_id)
    if any(store.ticket_status(ticket_id) is not TicketStatus.OBSERVED for ticket_id in source_ids):
        reserved, limit = store.request_usage()
        return ObservedInputResult(
            schema, policy.engagement_id, source_ids, None, None, None, None,
            None, reserved, limit, source_summary, None,
        )
    plan, source_evidence = _derive_plan(store, artifacts, access, sources)
    mission = replace(
        make_input_ticket(policy, plan), prerequisites=tuple(sorted(source_ids)),
    )
    used, cap = store.request_usage()
    # Reserve the fresh verifier's complete ticket before selecting a hunter.
    verifier_budget = make_input_ticket(policy, plan, verifier=True).request_budget
    available = cap - used - verifier_budget
    if available < mission.request_budget:
        return ObservedInputResult(
            schema, policy.engagement_id, source_ids, None, None, None, None,
            None, used, cap, source_summary, None,
        )
    opportunity = EvidenceOpportunity(
        opportunity_id=mission.ticket_id,
        kind=OpportunityKind.INPUT_BOUNDARY,
        target_url=mission.target_url, persona=mission.persona,
        evidence_tier=EvidenceTier.OBSERVED,
        source_artifact_ids=tuple(
            dict.fromkeys(ref for refs in source_evidence.values() for ref in refs)
        ),
        potential_impact=5, reachability=4, information_gain=4,
        estimated_requests=mission.request_budget, operational_risk=1,
        prerequisite_ids=tuple(sorted(source_ids)),
        resource_locks=mission.resource_locks,
    )
    selected_decision = TacticalDecisionEngine(
        policy, supported_kinds=(OpportunityKind.INPUT_BOUNDARY,),
        limits=DecisionLimits(max_new_tickets=1, request_capacity=available),
    ).decide((opportunity,)).decisions[0]
    if selected_decision.state is not DecisionState.SELECTED:
        raise PolicyBlocked(f"observed input work was not selected: {selected_decision.reason}")
    store.admit_evidence_derived_ticket(
        StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False),
        source_evidence, decision=selected_decision,
    )
    hunter = InputHunterWorker(policy, plan, mission, store, artifacts)
    input_summary = asyncio.run(DynamicCoordinator(
        store, hunter, owner="observed-input-hunter", max_workers=1,
        max_spend_usd=Decimal("0"), lease_seconds=20,
    ).run_until_idle())
    candidate = _durable_candidate(store, mission.ticket_id)
    candidate_status: CandidateStatus | None = None
    verifier_ticket_id: str | None = None
    report_path: Path | None = None
    if candidate is not None:
        candidate_status = store.submit_candidate(candidate, "observed-input-hunter")
        verifier_seed = make_input_ticket(policy, plan, verifier=True)
        verifier_mission = replace(
            verifier_seed,
            expected_evidence=verifier_seed.expected_evidence + ("observed_input_freshness_v1",),
            prerequisites=(mission.ticket_id,),
        )
        verifier_ticket_id = verifier_mission.ticket_id
        verifier_worker_id = "independent-observed-input-verifier"
        store.admit_verifier_ticket(
            candidate.candidate_id,
            StoredTicket.from_mission(verifier_mission, max_attempts=1, replay_safe=False),
            verifier_worker_id,
            registration_key="observed_input_v1",
            authorization_basis=InputBoundaryExpectation(
                access.ownership_contract_source,
                hashlib.sha256(access.expected_owner_canary.encode()).hexdigest(),
            ),
        )
        lease = asyncio.run(store.try_lease(verifier_ticket_id, verifier_worker_id, 30))
        if lease is None:
            raise RuntimeError("observed input verifier could not be leased")
        verified = _verify_input(
            candidate, policy, plan, verifier_mission, lease, store, artifacts,
        )
        if verified.lease_uncertain:
            asyncio.run(store.record_failure(lease, FailureDisposition.INCOMPLETE, verified.reason))
            store.stop("observed input verifier lease or transport is uncertain")
            candidate_status = store.candidate_status(candidate.candidate_id)
        else:
            baseline, proof, controls = _verification_refs(verified)
            try:
                if verified.status is CandidateStatus.VERIFIED:
                    refs = {step.name: step.artifact_sha256 for step in verified.steps}
                    store.require_fresh_observed_input_sessions(
                        candidate.candidate_id, lease, refs,
                        owner_tenant=plan.owner_tenant,
                        attacker_tenant=plan.attacker_tenant, base_url=plan.base_url,
                    )
                run_id = store.record_verification(
                    candidate.candidate_id, verifier_worker_id, verified.status,
                    baseline_artifacts=baseline, proof_artifacts=proof,
                    control_artifacts=controls, detail=verified.reason,
                    verifier_lease=lease,
                )
            except Exception as exc:
                asyncio.run(store.record_failure(
                    lease, FailureDisposition.INCOMPLETE,
                    f"verification commit uncertain: {type(exc).__name__}",
                ))
                store.stop("observed input verification commit is uncertain")
                candidate_status = store.candidate_status(candidate.candidate_id)
            else:
                candidate_status = store.candidate_status(candidate.candidate_id)
                if verified.status is CandidateStatus.VERIFIED:
                    report = render_persisted_input_report(
                        store, candidate, verified, run_id, plan,
                        reproduction_command=_reproduction_command(),
                        reproduction_note=(
                            "The command below is a separate synthetic capability replay on a fresh "
                            "case (seed 7). The observed run's own proof is the encrypted, "
                            "lease-bound verifier evidence listed above."
                        ),
                    )
                    for digest in set(
                        candidate.baseline_artifacts + candidate.proof_artifacts
                        + candidate.control_artifacts + baseline + proof + controls
                    ):
                        artifacts.label(digest, reference_ids=(f"report:{candidate.candidate_id}",))
                    report_path = output / "report.md"
                    _write_private(report_path, report.encode())
    reserved, limit = store.request_usage()
    return ObservedInputResult(
        schema, policy.engagement_id, source_ids, mission.ticket_id,
        store.ticket_status(mission.ticket_id), candidate_status,
        verifier_ticket_id, report_path, reserved, limit,
        source_summary, input_summary,
    )
