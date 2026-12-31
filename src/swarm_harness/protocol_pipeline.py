"""Durable local proof of the SSE fixture's missing per-channel authorization.

This module covers one finite, loopback-only event stream. It does not claim
coverage of WebSockets, desynchronization, or generic protocol parsing bugs.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field, replace
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import DynamicCoordinator, FailureDisposition, Lease, RunSummary, WorkerResult, WorkerVerdict
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer
from .protocol_target import start_protocol_test_server
from .protocol_testing import (
    ProtocolPlan, ProtocolStep, SseEvent, _Block, _Reject, _event,
    _expect_event, _identity, _login, _object, _ticket_set, parse_sse_event,
)
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StaleLeaseError, StoredTicket, migrate


@dataclass(frozen=True, slots=True)
class ProtocolPipelineVerification:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    steps: tuple[ProtocolStep, ...] = field(repr=False)
    lease_uncertain: bool = False


@dataclass(frozen=True, slots=True)
class ProtocolPipelineResult:
    schema: str
    engagement_id: str
    hunter_ticket_id: str
    hunter_status: TicketStatus
    candidate_status: CandidateStatus | None
    verifier_ticket_id: str | None
    report_path: Path | None
    requests_reserved: int
    request_limit: int
    summary: RunSummary


def make_protocol_ticket(
    policy: EngagementPolicy, plan: ProtocolPlan,
    urls: dict[str, tuple[str, str]], *, verifier: bool = False,
) -> MissionTicket:
    """Admit every exact nonce URL used by one eleven-request SSE proof."""

    base = plan.base_url.rstrip("/")
    allowlist = (
        ("POST", base + "/login"),
        ("GET", base + "/api/me"),
        ("GET", base + "/api/channels/" + plan.owner_channel),
        *( ("GET", urls[name][0]) for name in (
            "owner_event", "attacker_event", "wrong_event", "unauth_event",
            "protected_event", "candidate_event",
        )),
    )
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=urls["candidate_event"][0],
        persona=plan.attacker_persona,
        hypothesis=("Independently verify a foreign SSE channel message" if verifier else
                    "An authenticated tenant may receive another tenant's SSE channel message"),
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http_exchange", "raw_sse_frame", "fresh_identity", "matched_channel_controls"),
        success_criterion="A complete foreign SSE frame equals fresh owner-authoritative channel state",
        stop_criterion="Any identity, frame nonce, owner baseline, or control disagreement",
        request_budget=11,
        request_allowlist=allowlist,
        resource_locks=(f"sse-channel:{plan.owner_channel}:{plan.attacker_channel}",),
        priority=8 if verifier else 9,
    )


class _DurableProtocolProbe:
    """One executor with exact owner, attacker, and unauthenticated route roles."""

    def __init__(
        self, policy: EngagementPolicy, plan: ProtocolPlan, mission: MissionTicket,
        owner_ticket: MissionTicket, unauth_ticket: MissionTicket,
        urls: dict[str, tuple[str, str]], lease: Lease, store: PostgresStore,
        artifacts: SecureArtifactStore, *, renew_verifier_lease: bool = False,
    ):
        if mission != lease.ticket.mission or mission.persona != plan.attacker_persona:
            raise ValueError("SSE probe is not bound to its durable attacker ticket")
        self.policy, self.plan, self.mission = policy, plan, mission
        self.owner_ticket, self.unauth_ticket, self.urls = owner_ticket, unauth_ticket, urls
        self.lease, self.store, self.artifacts = lease, store, artifacts
        self.steps: list[ProtocolStep] = []
        base = plan.base_url.rstrip("/")
        owner_allowed = {
            ("POST", base + "/login", "authenticate"),
            ("GET", base + "/api/me", "read"),
            ("GET", base + "/api/channels/" + plan.owner_channel, "read"),
            ("GET", urls["owner_event"][0], "read"),
        }
        attacker_allowed = {
            ("POST", base + "/login", "authenticate"),
            ("GET", base + "/api/me", "read"),
            *(("GET", urls[name][0], "read") for name in (
                "attacker_event", "wrong_event", "protected_event", "candidate_event",
            )),
        }
        unauth_allowed = {("GET", urls["unauth_event"][0], "read")}

        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            request = (method, url, action)
            if (method, url) not in mission.request_allowlist:
                raise PolicyBlocked("request absent from the durable SSE ticket")
            if ticket == mission:
                allowed = ticket.persona == plan.attacker_persona and request in attacker_allowed
            elif ticket == owner_ticket:
                allowed = ticket.persona == plan.owner_persona and request in owner_allowed
            elif ticket == unauth_ticket:
                allowed = ticket.persona == "unauthenticated" and request in unauth_allowed
            else:
                allowed = False
            if not allowed:
                raise PolicyBlocked("SSE persona, action, or route is not admitted for this lease")
            if renew_verifier_lease:
                try:
                    confirmed = asyncio.run(store.heartbeat(lease, 30))
                except Exception as exc:
                    raise StaleLeaseError("independent SSE verifier could not confirm its lease") from exc
                if not confirmed:
                    raise StaleLeaseError("independent SSE verifier lost its lease before dispatch")
            store.reserve_requests(lease, 1, str(uuid4()))

        self.executor = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve)

    def send(
        self, name: str, ticket: MissionTicket, method: str, url: str,
        *, token: str | None = None, payload: dict[str, str] | None = None,
    ) -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if payload else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = self.executor.request(
            ticket, method=method, url=url,
            action="authenticate" if method == "POST" else "read", headers=headers,
            body=json.dumps(payload, sort_keys=True).encode() if payload else b"",
        )
        raw = exchange.artifact_bytes()
        digest = self.artifacts.put(raw)
        self.store.record_artifact(
            digest, len(raw), "application/json", str(self.artifacts.objects / digest), False,
            producer_lease=self.lease,
        )
        self.steps.append(ProtocolStep(name, digest, exchange))
        return exchange

    def refs(self) -> dict[str, str]:
        return {step.name: step.artifact_sha256 for step in self.steps}

    def evidence(self) -> tuple[str, ...]:
        return tuple(step.artifact_sha256 for step in self.steps)


def _fresh_baselines(
    probe: _DurableProtocolProbe, *, hunter_session_digests: frozenset[str] = frozenset(),
) -> tuple[str, str, dict[str, object], SseEvent]:
    plan = probe.plan
    base = plan.base_url.rstrip("/")
    alice = _login(probe, probe.owner_ticket, plan, plan.owner_persona,
                   plan.owner_password, plan.owner_tenant)
    bob = _login(probe, probe.mission, plan, plan.attacker_persona,
                 plan.attacker_password, plan.attacker_tenant)
    if alice == bob:
        raise _Reject("fresh owner and attacker sessions are identical")
    if hunter_session_digests.intersection((
        hashlib.sha256(alice.encode()).hexdigest(),
        hashlib.sha256(bob.encode()).hexdigest(),
    )):
        raise _Block("verifier session reused hunter token")
    _identity(probe, probe.owner_ticket, base + "/api/me", plan.owner_persona, plan.owner_tenant, alice)
    _identity(probe, probe.mission, base + "/api/me", plan.attacker_persona, plan.attacker_tenant, bob)
    owner_meta = probe.send(
        "owner_channel_metadata", probe.owner_ticket, "GET",
        base + "/api/channels/" + plan.owner_channel, token=alice,
    )
    if owner_meta.status != 200:
        raise _Block(f"owner_channel_metadata: baseline unavailable ({owner_meta.status})")
    metadata = _object(owner_meta, "owner_channel_metadata")
    if (metadata.get("channel"), metadata.get("owner"), metadata.get("tenant"), metadata.get("secret")) != (
        plan.owner_channel, plan.owner_persona, plan.owner_tenant, plan.expected_owner_canary,
    ):
        raise _Reject("owner channel metadata did not establish exact controlled canary")
    owner_event, _ = _event(probe, "owner_event", probe.owner_ticket, probe.urls["owner_event"], alice)
    _expect_event(
        owner_event, channel=plan.owner_channel, owner=plan.owner_persona,
        tenant=plan.owner_tenant, secret=plan.expected_owner_canary,
    )
    if owner_event.data != metadata:
        raise _Reject("owner SSE frame did not equal owner-authoritative channel metadata")
    own_event, _ = _event(probe, "attacker_own_event", probe.mission, probe.urls["attacker_event"], bob)
    _expect_event(
        own_event, channel=plan.attacker_channel, owner=plan.attacker_persona,
        tenant=plan.attacker_tenant,
    )
    if own_event.data["secret"] == metadata["secret"]:
        raise _Reject("owner and attacker SSE canaries are not distinct")
    return alice, bob, metadata, owner_event


def _controls(probe: _DurableProtocolProbe, bob: str) -> None:
    urls = probe.urls
    wrong = probe.send("wrong_channel_control", probe.mission, "GET", urls["wrong_event"][0], token=bob)
    unauth = probe.send("unauthenticated_control", probe.unauth_ticket, "GET", urls["unauth_event"][0])
    protected = probe.send("protected_channel_control", probe.mission, "GET", urls["protected_event"][0], token=bob)
    if (wrong.status, unauth.status, protected.status) != (404, 401, 403):
        raise _Reject("wrong-channel, unauthenticated, or protected-channel control disagreed")


class ProtocolHunterWorker:
    def __init__(
        self, policy: EngagementPolicy, plan: ProtocolPlan, mission: MissionTicket,
        owner_ticket: MissionTicket, unauth_ticket: MissionTicket,
        urls: dict[str, tuple[str, str]], store: PostgresStore, artifacts: SecureArtifactStore,
    ):
        self.policy, self.plan, self.mission = policy, plan, mission
        self.owner_ticket, self.unauth_ticket, self.urls = owner_ticket, unauth_ticket, urls
        self.store, self.artifacts = store, artifacts

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        probe = _DurableProtocolProbe(
            self.policy, self.plan, self.mission, self.owner_ticket, self.unauth_ticket,
            self.urls, lease, self.store, self.artifacts,
        )
        try:
            _, bob, metadata, _ = _fresh_baselines(probe)
            _controls(probe, bob)
            url, nonce = self.urls["candidate_event"]
            candidate_exchange = probe.send("foreign_channel_event", self.mission, "GET", url, token=bob)
            refs = probe.refs()
            if candidate_exchange.status == 403:
                self.store.record_negative_proof(
                    lease,
                    baseline_artifacts=(refs["owner_channel_metadata"], refs["owner_event"],
                                        refs["attacker_own_event"]),
                    control_artifacts=(refs["wrong_channel_control"], refs["unauthenticated_control"],
                                       refs["protected_channel_control"]),
                    tested_artifacts=(refs["foreign_channel_event"],),
                )
                return WorkerResult(
                    self.mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE, probe.evidence(),
                    detail="fresh Bob session was denied foreign SSE channel; controls agreed",
                )
            try:
                foreign = parse_sse_event(candidate_exchange, nonce)
            except ValueError as exc:
                raise _Reject(f"foreign_channel_event: {exc}") from exc
            if foreign.data != metadata:
                raise _Reject("foreign SSE frame did not equal owner-authoritative channel state")
            candidate = Candidate(
                engagement_id=self.policy.engagement_id, ticket_id=self.mission.ticket_id,
                protected_effect="Bob received Alice's exact private tenant-a canary in a complete SSE data frame",
                baseline_artifacts=tuple(refs[name] for name in (
                    "login_alice", "login_bob", "identity_alice", "identity_bob", "owner_channel_metadata",
                    "owner_event", "attacker_own_event",
                )),
                control_artifacts=tuple(refs[name] for name in (
                    "wrong_channel_control", "unauthenticated_control", "protected_channel_control",
                )),
                proof_artifacts=(refs["foreign_channel_event"],),
                owner_persona=self.plan.owner_persona, attacker_persona=self.plan.attacker_persona,
            )
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.CANDIDATE, probe.evidence(),
                detail="complete foreign SSE frame equals owner metadata; independent verification required",
                candidate=candidate,
            )
        except (PolicyBlocked, _Block, _Reject, OSError, TimeoutError, ValueError) as exc:
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.BLOCKED, probe.evidence(),
                detail=f"{type(exc).__name__}: {exc}",
            )


def _verify_protocol(
    candidate: Candidate, policy: EngagementPolicy, plan: ProtocolPlan,
    mission: MissionTicket, owner_ticket: MissionTicket, unauth_ticket: MissionTicket,
    urls: dict[str, tuple[str, str]], lease: Lease, store: PostgresStore,
    artifacts: SecureArtifactStore,
) -> ProtocolPipelineVerification:
    probe = _DurableProtocolProbe(
        policy, plan, mission, owner_ticket, unauth_ticket, urls, lease, store,
        artifacts, renew_verifier_lease=True,
    )
    try:
        if (
            candidate.engagement_id != policy.engagement_id
            or candidate.owner_persona != plan.owner_persona
            or candidate.attacker_persona != plan.attacker_persona
            or not candidate.baseline_artifacts or not candidate.control_artifacts
            or not candidate.proof_artifacts
        ):
            raise _Reject("candidate identity or hunter proof roles disagreed")
        hunter_sessions = _hunter_session_digests(candidate, plan, artifacts)
        _, bob, metadata, owner_event = _fresh_baselines(
            probe, hunter_session_digests=hunter_sessions,
        )
        _controls(probe, bob)
        foreign_event, _ = _event(
            probe, "foreign_channel_event", mission, urls["candidate_event"], bob,
        )
        if (
            foreign_event.data != metadata or foreign_event.data != owner_event.data
            or foreign_event.data.get("secret") != plan.expected_owner_canary
        ):
            raise _Reject("foreign SSE frame did not equal owner-authoritative channel state")
        return ProtocolPipelineVerification(
            candidate.candidate_id, mission.ticket_id, CandidateStatus.VERIFIED,
            "fresh Bob session received Alice's complete nonce-bound SSE frame with all channel controls",
            tuple(probe.steps),
        )
    except StaleLeaseError as exc:
        return ProtocolPipelineVerification(
            candidate.candidate_id, mission.ticket_id, CandidateStatus.BLOCKED,
            f"{type(exc).__name__}: {exc}", tuple(probe.steps), True,
        )
    except (OSError, TimeoutError) as exc:
        return ProtocolPipelineVerification(
            candidate.candidate_id, mission.ticket_id, CandidateStatus.BLOCKED,
            f"{type(exc).__name__}: {exc}", tuple(probe.steps), True,
        )
    except (PolicyBlocked, _Block) as exc:
        return ProtocolPipelineVerification(
            candidate.candidate_id, mission.ticket_id, CandidateStatus.BLOCKED,
            f"{type(exc).__name__}: {exc}", tuple(probe.steps),
        )
    except (_Reject, ValueError) as exc:
        return ProtocolPipelineVerification(
            candidate.candidate_id, mission.ticket_id, CandidateStatus.REJECTED,
            str(exc), tuple(probe.steps),
        )


def _verification_refs(result: ProtocolPipelineVerification) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    refs = {step.name: step.artifact_sha256 for step in result.steps}
    baseline = tuple(refs[name] for name in (
        "login_alice", "login_bob", "identity_alice", "identity_bob", "owner_channel_metadata",
        "owner_event", "attacker_own_event",
    ) if name in refs)
    proof = (refs["foreign_channel_event"],) if "foreign_channel_event" in refs else ()
    controls = tuple(refs[name] for name in (
        "wrong_channel_control", "unauthenticated_control", "protected_channel_control",
    ) if name in refs)
    return baseline, proof, controls


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _durable_candidate(store: PostgresStore, ticket_id: str) -> Candidate | None:
    with store._connection() as conn:
        row = conn.execute(
            "SELECT * FROM candidates WHERE engagement_id=%s AND ticket_id=%s",
            (store.engagement_id, ticket_id),
        ).fetchone()
    if row is None:
        return None
    return Candidate(
        engagement_id=row["engagement_id"], ticket_id=row["ticket_id"],
        protected_effect=row["protected_effect"],
        baseline_artifacts=tuple(row["baseline_artifacts"]),
        control_artifacts=tuple(row["control_artifacts"]),
        proof_artifacts=tuple(row["proof_artifacts"]),
        owner_persona=row["owner_persona"], attacker_persona=row["attacker_persona"],
        candidate_id=row["candidate_id"],
    )


def _hunter_session_digests(
    candidate: Candidate, plan: ProtocolPlan, artifacts: SecureArtifactStore,
) -> frozenset[str]:
    """Read both hunter logins from candidate-bound encrypted lease evidence."""

    if len(candidate.baseline_artifacts) < 2:
        raise _Reject("candidate lacks hunter login evidence for freshness comparison")
    digests: set[str] = set()
    for ref, persona, tenant in zip(
        candidate.baseline_artifacts[:2],
        (plan.owner_persona, plan.attacker_persona),
        (plan.owner_tenant, plan.attacker_tenant),
    ):
        try:
            saved = json.loads(artifacts.get(ref))
            request = json.loads(base64.b64decode(saved["request_body_b64"], validate=True))
            response = json.loads(base64.b64decode(saved["response_body_b64"], validate=True))
            token = response["access_token"]
        except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            raise _Reject("candidate hunter login evidence is unreadable") from exc
        if (
            saved.get("method") != "POST" or saved.get("url") != plan.base_url.rstrip("/") + "/login"
            or saved.get("status") != 200 or request.get("username") != persona
            or response.get("user") != persona or response.get("tenant") != tenant
            or response.get("token_type") != "Bearer" or not isinstance(token, str) or not token
        ):
            raise _Reject("candidate hunter login identity evidence disagreed")
        digests.add(hashlib.sha256(token.encode()).hexdigest())
    if len(digests) != 2:
        raise _Reject("hunter owner and attacker sessions were identical")
    return frozenset(digests)


def _local_poc() -> str:
    return '''PYTHONPATH=src python3 - <<'PY'
import json
import secrets
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from swarm_harness.protocol_target import start_protocol_test_server

def request(base, path, token=None, body=None):
    headers = {"Authorization": "Bearer " + token} if token else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except HTTPError as error:
        return error.code, dict(error.headers), error.read()

def data(frame, nonce):
    status, headers, raw = frame
    assert status == 200 and headers["Content-Type"].startswith("text/event-stream"), frame
    assert raw.endswith(b"\\n\\n") and raw.count(b"\\n\\n") == 1, raw
    fields = dict(line.split(": ", 1) for line in raw[:-2].decode().split("\\n"))
    assert fields["event"] == "channel-message" and fields["id"] == nonce, fields
    return json.loads(fields["data"])

with start_protocol_test_server() as target:
    base = target.base_url
    alice = json.loads(request(base, "/login", body={"username": "alice", "password": target.credentials.alice_password})[2])["access_token"]
    bob = json.loads(request(base, "/login", body={"username": "bob", "password": target.credentials.bob_password})[2])["access_token"]
    assert json.loads(request(base, "/api/me", alice)[2]) == {"user": "alice", "tenant": "tenant-a"}
    assert json.loads(request(base, "/api/me", bob)[2]) == {"user": "bob", "tenant": "tenant-b"}
    owner = json.loads(request(base, "/api/channels/tenant-a", alice)[2])
    def event(route, channel, token):
        nonce = secrets.token_urlsafe(12)
        path = route + "?" + urlencode({"channel": channel, "nonce": nonce})
        return request(base, path, token), nonce
    owner_frame, owner_nonce = event("/events/protected", "tenant-a", alice)
    own_frame, own_nonce = event("/events/protected", "tenant-b", bob)
    wrong_frame, _ = event("/events/vulnerable", "missing-control", bob)
    unauth_frame, _ = event("/events/vulnerable", "tenant-a", None)
    protected_frame, _ = event("/events/protected", "tenant-a", bob)
    foreign_frame, foreign_nonce = event("/events/vulnerable", "tenant-a", bob)
    assert data(owner_frame, owner_nonce) == owner
    assert data(own_frame, own_nonce)["tenant"] == "tenant-b"
    assert [wrong_frame[0], unauth_frame[0], protected_frame[0]] == [404, 401, 403]
    foreign = data(foreign_frame, foreign_nonce)
    assert foreign == owner and foreign["secret"] == target.state.alice_canary
    print(json.dumps({"attacker_tenant": "tenant-b", "foreign_channel": foreign["channel"], "foreign_canary": foreign["secret"], "controls": [wrong_frame[0], unauth_frame[0], protected_frame[0]]}))
PY'''


def render_persisted_protocol_report(
    store: PostgresStore, candidate: Candidate, verified: ProtocolPipelineVerification,
    run_id: str, plan: ProtocolPlan, urls: dict[str, tuple[str, str]],
) -> str:
    """Write only from a durable verified run and its readable encrypted frames."""

    if verified.status is not CandidateStatus.VERIFIED:
        raise ValueError("only a verified independent SSE proof can be reported")
    baseline, proof, controls = _verification_refs(verified)
    store.require_verified_run(
        candidate.candidate_id, run_id, verified.verifier_ticket_id,
        baseline_artifacts=baseline, proof_artifacts=proof, control_artifacts=controls,
    )
    if store.artifact_reader is None:
        raise ValueError("persisted SSE report requires readable encrypted evidence")
    steps = {step.name: step for step in verified.steps}
    for step in verified.steps:
        if store.artifact_reader(step.artifact_sha256) != step.exchange.artifact_bytes():
            raise ValueError(f"persisted SSE exchange disagreed: {step.name}")
    metadata = _object(steps["owner_channel_metadata"].exchange, "owner_channel_metadata")
    owner = parse_sse_event(steps["owner_event"].exchange, urls["owner_event"][1])
    foreign = parse_sse_event(steps["foreign_channel_event"].exchange, urls["candidate_event"][1])
    if (
        foreign.data != owner.data or foreign.data != metadata
        or foreign.data.get("secret") != plan.expected_owner_canary
        or foreign.data.get("tenant") == plan.attacker_tenant
        or tuple(steps[name].exchange.status for name in (
            "wrong_channel_control", "unauthenticated_control", "protected_channel_control",
        )) != (404, 401, 403)
    ):
        raise ValueError("persisted SSE report disagrees with exact owner/control proof")
    return "\n".join((
        "# Local SSE fixture: cross-tenant channel read",
        "",
        "## Summary",
        "Bob's authenticated subscription received Alice's private tenant-a channel message, including the exact owner canary. Fresh owner state and three falsifying controls confirmed the boundary failure.",
        "",
        "## Impact",
        "A tenant-b user reads a tenant-a private event in this disposable local fixture. No external target or generic protocol coverage is claimed.",
        "",
        "## Proof from fresh independent verifier",
        f"- Candidate: `{candidate.candidate_id}`; verifier ticket: `{verified.verifier_ticket_id}`; run: `{run_id}`.",
        f"- Owner GET `{plan.base_url}/api/channels/{plan.owner_channel}`: 200, `{json.dumps(metadata, sort_keys=True)}`; encrypted artifact `{steps['owner_channel_metadata'].artifact_sha256}`.",
        f"- Owner GET `{urls['owner_event'][0]}`: complete SSE frame with nonce `{owner.event_id}`; encrypted artifact `{steps['owner_event'].artifact_sha256}`.",
        f"- Bob GET `{urls['candidate_event'][0]}`: complete SSE frame with nonce `{foreign.event_id}` and exact owner data `{json.dumps(foreign.data, sort_keys=True)}`; encrypted artifact `{steps['foreign_channel_event'].artifact_sha256}`.",
        f"- Bob wrong channel `{urls['wrong_event'][0]}`: 404; unauthenticated owner channel: 401; protected owner channel: 403.",
        "- All eleven fresh verifier requests were reserved before dispatch; raw HTTP exchanges include the bounded SSE frame bytes and are encrypted under the verifier lease.",
        "",
        "## Steps to reproduce on a disposable fixture",
        "Run from the repository root. The script starts a new loopback fixture and obtains disposable credentials and canaries at runtime.",
        "```bash",
        _local_poc(),
        "```",
        "",
        "## Remediation",
        "Check channel ownership and tenant membership before emitting every SSE event, as the protected route does.",
        "",
    ))


def run_protocol_pipeline(
    dsn: str, output_dir: str | Path, *, schema: str | None = None,
    cross_tenant_sse_enabled: bool = True,
    disable_after_hunt: bool = False,
    verifier_expected_canary: str | None = None,
) -> ProtocolPipelineResult:
    """Run one bounded local SSE proof and persist only independently verified impact."""

    schema = schema or f"protocol_{uuid4().hex}"
    migrate(dsn, schema)
    output = Path(output_dir) / schema
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with start_protocol_test_server() as target:
        target.state.cross_tenant_sse_enabled = cross_tenant_sse_enabled
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id, allowed_origins=(target.base_url,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            # Only exact fixture login POSTs are admitted by the tickets.
            max_requests=24, max_concurrency=1, allow_mutations=True,
        )
        key = os.urandom(32)
        _write_private(output / "artifact-key.bin", key)
        artifacts = SecureArtifactStore(
            output / "artifacts", key=key, retention_days=policy.artifact_retention_days,
        )
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        store.admit_engagement(policy)
        plan = ProtocolPlan(
            base_url=target.base_url, owner_persona="alice", attacker_persona="bob",
            owner_tenant="tenant-a", attacker_tenant="tenant-b",
            owner_channel="tenant-a", attacker_channel="tenant-b",
            expected_owner_canary=target.state.alice_canary,
            owner_password=target.credentials.alice_password,
            attacker_password=target.credentials.bob_password,
        )
        owner_ticket, _, unauth_ticket, urls = _ticket_set(policy, plan, "sse-hunter-" + uuid4().hex)
        mission = make_protocol_ticket(policy, plan, urls)
        store.admit_ticket(StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False))
        hunter = ProtocolHunterWorker(
            policy, plan, mission, owner_ticket, unauth_ticket, urls, store, artifacts,
        )
        summary = asyncio.run(DynamicCoordinator(
            store, hunter, owner="sse-hunter", max_workers=1,
            max_spend_usd=Decimal("0"), lease_seconds=20,
        ).run_until_idle())
        candidate = _durable_candidate(store, mission.ticket_id)
        candidate_status: CandidateStatus | None = None
        verifier_ticket_id: str | None = None
        report_path: Path | None = None
        if candidate is not None:
            candidate_status = store.submit_candidate(candidate, "sse-hunter")
            if disable_after_hunt:
                target.state.cross_tenant_sse_enabled = False
            verifier_plan = (replace(plan, expected_owner_canary=verifier_expected_canary)
                             if verifier_expected_canary is not None else plan)
            verifier_owner, _, verifier_unauth, verifier_urls = _ticket_set(
                policy, verifier_plan, "sse-verifier-" + uuid4().hex,
            )
            verifier_mission = make_protocol_ticket(policy, verifier_plan, verifier_urls, verifier=True)
            verifier_ticket_id = verifier_mission.ticket_id
            verifier_worker_id = "independent-sse-verifier"
            store.admit_verifier_ticket(
                candidate.candidate_id,
                StoredTicket.from_mission(verifier_mission, max_attempts=1, replay_safe=False),
                verifier_worker_id,
            )
            lease = asyncio.run(store.try_lease(verifier_ticket_id, verifier_worker_id, 30))
            if lease is None:
                raise RuntimeError("independent SSE verifier ticket could not be leased")
            verified = _verify_protocol(
                candidate, policy, verifier_plan, verifier_mission,
                verifier_owner, verifier_unauth, verifier_urls, lease, store, artifacts,
            )
            if verified.lease_uncertain:
                asyncio.run(store.record_failure(lease, FailureDisposition.INCOMPLETE, verified.reason))
                store.stop("independent SSE verification lease or transport is uncertain")
                candidate_status = store.candidate_status(candidate.candidate_id)
            else:
                baseline, proof, controls = _verification_refs(verified)
                try:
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
                    store.stop("independent SSE verification commit is uncertain")
                    candidate_status = store.candidate_status(candidate.candidate_id)
                else:
                    candidate_status = store.candidate_status(candidate.candidate_id)
                    if verified.status is CandidateStatus.VERIFIED:
                        for digest in set(
                            candidate.baseline_artifacts + candidate.proof_artifacts
                            + candidate.control_artifacts + baseline + proof + controls
                        ):
                            artifacts.label(digest, reference_ids=(f"report:{candidate.candidate_id}",))
                        report = render_persisted_protocol_report(
                            store, candidate, verified, run_id, verifier_plan, verifier_urls,
                        )
                        report_path = output / "report.md"
                        _write_private(report_path, report.encode())
        requests_used, request_limit = store.request_usage()
        return ProtocolPipelineResult(
            schema, engagement_id, mission.ticket_id, store.ticket_status(mission.ticket_id),
            candidate_status, verifier_ticket_id, report_path,
            requests_used, request_limit, summary,
        )
