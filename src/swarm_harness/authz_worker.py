"""Evidence-derived cross-persona export test with bounded, durable controls.

This worker emits a candidate, a controlled negative, or an incomplete result.
It cannot declare VERIFIED. The owner's expected export is loaded from an
accepted authenticated discovery capture, never from target fixture truth.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import json
import secrets
from typing import Callable, Protocol
from urllib.parse import urlsplit, urlunsplit
from uuid import NAMESPACE_URL, uuid5

from .auth_discovery import AuthPlan, ObservedProtectedObject
from .authz_assessment import ReadControlPlan, ReadOutcome, assess_cross_persona_read
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import Candidate, EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .policy import PolicyBlocked, PolicyEnforcer
from .persona_sessions import SessionError
from .storage import StoredTicket


class EvidenceStore(Protocol):
    def put(self, data: bytes) -> str: ...
    def get(self, digest: str) -> bytes: ...


class ReadWorkerStore(Protocol):
    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool: ...
    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool: ...
    def record_negative_proof(self, lease: Lease, *, baseline_artifacts: tuple[str, ...],
                              control_artifacts: tuple[str, ...],
                              tested_artifacts: tuple[str, ...]) -> bool: ...


@dataclass(frozen=True, slots=True)
class _OwnerExport:
    method: str
    url: str
    status: int
    response_body: bytes


def wrong_object_control_url(descriptor: ObservedProtectedObject) -> str:
    """Change only the observed object-ID path segment for a missing control."""

    parts = urlsplit(descriptor.candidate_url)
    segments = parts.path.split("/")
    positions = [index for index, value in enumerate(segments)
                 if value == descriptor.owner_object_id]
    if len(positions) != 1 or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError("candidate has no unique query-free object ID segment")
    sentinel = "missing-control-" + hashlib.sha256(
        descriptor.candidate_url.encode("utf-8"),
    ).hexdigest()[:20]
    segments[positions[0]] = sentinel
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), "", ""))


def read_control_plan(descriptor: ObservedProtectedObject, identity_url: str) -> ReadControlPlan:
    return ReadControlPlan(
        owner_persona=descriptor.owner_persona,
        owner_tenant=descriptor.owner_tenant,
        owner_object_id=descriptor.owner_object_id,
        owner_export_url=descriptor.candidate_url,
        owner_object_url=descriptor.owner_object_url,
        peer_persona=descriptor.attacker_persona,
        peer_tenant=descriptor.attacker_tenant,
        peer_object_id=descriptor.attacker_object_id,
        peer_export_url=descriptor.attacker_candidate_url,
        peer_identity_url=identity_url,
        wrong_object_url=wrong_object_control_url(descriptor),
    )


def build_observed_read_ticket(
    policy: EngagementPolicy, plan: AuthPlan, descriptor: ObservedProtectedObject,
) -> StoredTicket:
    """Make an exact GET mission from owner and peer observed links."""

    control = read_control_plan(descriptor, plan.identity_url)
    if descriptor.evidence_tier != "OBSERVED" or not descriptor.source_ticket_ids:
        raise ValueError("read test requires observed causal source tickets")
    identifier = str(uuid5(
        NAMESPACE_URL,
        f"observed-read-v1:{policy.engagement_id}:{descriptor.attacker_persona}:"
        f"{descriptor.candidate_url}:{descriptor.owner_candidate_ref}",
    ))
    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=descriptor.candidate_url,
        persona=descriptor.attacker_persona,
        hypothesis=("A different tenant can read the owner's private export through "
                    "an owner-observed link"),
        permitted_tools=("proxied_http",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("identity", "own export", "wrong object", "protected route",
                           "candidate export"),
        success_criterion="exact whole owner export in peer session with all controls agreeing",
        stop_criterion="identity, ownership, control, policy, budget or artifact disagreement",
        # Four reads plus a worst-case fourth-read 401, fresh login/identity,
        # one exact replay, and three repeated controls under the new session.
        request_budget=12,
        request_allowlist=(
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", control.peer_export_url), ("GET", control.wrong_object_url),
            ("GET", control.owner_object_url), ("GET", control.owner_export_url),
        ),
        prerequisites=tuple(sorted(set(descriptor.source_ticket_ids))),
        resource_locks=(f"account:{descriptor.attacker_persona}",
                        f"object:{descriptor.owner_object_id}"),
        priority=8,
        idempotency_key=identifier,
        ticket_id=identifier,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return StoredTicket.from_mission(mission, max_attempts=1)


@dataclass(slots=True)
class ObservedReadWorker:
    policy: EngagementPolicy
    plan: AuthPlan
    descriptor: ObservedProtectedObject
    artifacts: EvidenceStore
    artifact_path: Callable[[str], str]
    store: ReadWorkerStore
    executor_for_lease: Callable[[Lease], ExecutorFactory]

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _owner_export(self) -> _OwnerExport:
        raw_bytes = self.artifacts.get(self.descriptor.owner_candidate_ref)
        if hashlib.sha256(raw_bytes).hexdigest() != self.descriptor.owner_candidate_ref:
            raise ValueError("owner capture digest disagreed")
        raw = json.loads(raw_bytes)
        if (raw.get("method"), raw.get("url"), raw.get("status")) != (
            "GET", self.descriptor.candidate_url, 200,
        ):
            raise ValueError("owner export capture route or status disagreed")
        body = base64.b64decode(raw["response_body_b64"], validate=True)
        if hashlib.sha256(body).hexdigest() != self.descriptor.candidate_response_sha256:
            raise ValueError("owner export response hash disagreed")
        return _OwnerExport(raw["method"], raw["url"], raw["status"], body)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        expected = build_observed_read_ticket(self.policy, self.plan, self.descriptor).mission
        if mission != expected:
            raise ValueError("leased read mission differs from evidence-derived mission")
        control = read_control_plan(self.descriptor, self.plan.identity_url)
        owner_export = self._owner_export()
        evidence: list[str] = []
        refs: dict[str, str] = {}
        serial = 0

        def reserve(_ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            nonlocal serial
            serial += 1
            self.store.reserve_requests(lease, 1, f"read:{lease.lease_id}:{serial}")

        def capture(name: str, exchange):
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json", self.artifact_path(digest),
                False, producer_lease=lease,
            )
            refs[name] = digest
            evidence.append(digest)
            return exchange

        def result_evidence() -> tuple[str, ...]:
            # The independent verifier binds the first two accepted result
            # artifacts to the hunter's active login and identity. Retain all
            # expired-session captures after them for an auditable history.
            if "login" not in refs or "identity" not in refs:
                return tuple(dict.fromkeys(evidence))
            return tuple(dict.fromkeys((refs["login"], refs["identity"], *evidence)))

        def blocked_status(name: str, exchange) -> str | None:
            if exchange.status == 401:
                return f"{name} remained unauthorized after the bounded identity recheck"
            if exchange.status == 429:
                retry_after = next((value for key, value in exchange.response_headers
                                    if key.lower() == "retry-after"), "")
                bounded = "".join(char for char in retry_after[:64] if char.isprintable())
                suffix = f"; Retry-After={bounded}" if bounded else ""
                return f"{name} was rate-limited{suffix}"
            if name == "peer_own_export" and exchange.status == 403:
                return "peer own-export baseline was forbidden"
            return None

        adapter = BrokeredHttpAdapter(
            self.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        login = None
        try:
            password = self.plan.password_for_persona(mission.persona)
            if self.plan.mode == "bearer_json":
                login = adapter.authenticate(
                    mission, session_id="read-" + secrets.token_hex(12),
                    expected_tenant=self.descriptor.attacker_tenant,
                    password=password, login_url=self.plan.login_url,
                    identity_url=self.plan.identity_url,
                    token_lifetime=self.plan.credential_lifetime,
                )
            else:
                login = adapter.authenticate_cookie_json(
                    mission, session_id="read-" + secrets.token_hex(12),
                    expected_tenant=self.descriptor.attacker_tenant,
                    password=password, login_url=self.plan.login_url,
                    identity_url=self.plan.identity_url,
                    credential_lifetime=self.plan.credential_lifetime,
                    recipe=self.plan.cookie_recipe,
                )
            capture("login", login.login_exchange)
            identity = capture("identity", login.identity_exchange)

            routes = (
                ("peer_own_export", control.peer_export_url),
                ("wrong_object", control.wrong_object_url),
                ("protected_object", control.owner_object_url),
                ("candidate", control.owner_export_url),
            )
            reads = {}
            for name, url in routes:
                read = adapter.read_with_reacquisition(login, mission, url=url, plan=self.plan)
                if read.reacquired:
                    if read.first_exchange is not None:
                        capture(f"expired_{name}", read.first_exchange)
                    assert read.refreshed_login is not None
                    login = read.active_login
                    capture("login_reacquired", login.login_exchange)
                    capture("identity_reacquired", login.identity_exchange)
                    refs["login"] = refs["login_reacquired"]
                    refs["identity"] = refs["identity_reacquired"]
                    identity = login.identity_exchange
                    # Every decisive baseline and control now comes from one
                    # freshly checked session. Previous reads remain audit
                    # artifacts, never proof or control references.
                    reads.clear()
                    reads[name] = capture(name, read.exchange)
                    blocked = blocked_status(name, read.exchange)
                    if blocked:
                        return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                            result_evidence(), detail=blocked)
                    for other_name, other_url in routes:
                        if other_name == name:
                            continue
                        exchange = capture(other_name, adapter.request(
                            login.key, mission, method="GET", url=other_url, action="read",
                        ))
                        reads[other_name] = exchange
                        blocked = blocked_status(other_name, exchange)
                        if blocked:
                            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                                result_evidence(), detail=blocked)
                    break
                exchange = capture(name, read.exchange)
                reads[name] = exchange
                blocked = blocked_status(name, exchange)
                if blocked:
                    return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                        result_evidence(), detail=blocked)

            own, wrong, protected, candidate_exchange = (
                reads[name] for name, _ in routes
            )
            assessment = assess_cross_persona_read(
                control, owner_export=owner_export,
                peer_identity=identity, peer_own_export=own,
                wrong_object=wrong, protected_object=protected,
                candidate=candidate_exchange,
            )
            if assessment.outcome is ReadOutcome.CANDIDATE:
                candidate = Candidate(
                    engagement_id=self.policy.engagement_id,
                    ticket_id=mission.ticket_id,
                    protected_effect=assessment.protected_effect or "",
                    proof_artifacts=(refs["candidate"],),
                    control_artifacts=(refs["wrong_object"], refs["protected_object"]),
                    baseline_artifacts=(refs["identity"], refs["peer_own_export"]),
                    owner_persona=self.descriptor.owner_persona,
                    attacker_persona=self.descriptor.attacker_persona,
                )
                return WorkerResult(
                    mission.ticket_id, WorkerVerdict.CANDIDATE, result_evidence(),
                    detail=assessment.reason, candidate=candidate,
                )
            if assessment.outcome is ReadOutcome.CLEAN:
                self.store.record_negative_proof(
                    lease, baseline_artifacts=(refs["identity"], refs["peer_own_export"]),
                    control_artifacts=(refs["wrong_object"], refs["protected_object"]),
                    tested_artifacts=(refs["candidate"],),
                )
                return WorkerResult(
                    mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE, result_evidence(),
                    detail=assessment.reason,
                )
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.INCOMPLETE, result_evidence(),
                detail=assessment.reason,
            )
        except BrokeredAuthenticationError as exc:
            for index, exchange in enumerate(exc.exchanges):
                capture(f"failed_auth_{index}", exchange)
            verdict = (WorkerVerdict.INCOMPLETE if exc.transport_uncertain
                       else WorkerVerdict.BLOCKED)
            return WorkerResult(mission.ticket_id, verdict,
                                result_evidence(),
                                detail=str(exc))
        except (PolicyBlocked, SessionError, OSError, TimeoutError, ValueError,
                json.JSONDecodeError) as exc:
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.BLOCKED,
                result_evidence(),
                detail=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if login is not None:
                try:
                    adapter.close_session(login.key)
                except SessionError:
                    # A failed reacquisition may already have closed the old
                    # credential. No session is left active in that case.
                    pass
