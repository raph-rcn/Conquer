"""Evidence-bound ticket planning for the controlled two-tenant fixture.

This module does not claim generic route discovery. The vulnerable route
variant and the two project IDs are fixture contracts; only the owner object's
ID and canary are taken from authenticated captured traffic. A derived ticket
is a hypothesis. The hunter and a separate verifier establish any finding.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import re
import secrets
from typing import Callable
from uuid import NAMESPACE_URL, uuid5

from .artifacts import ArtifactStore
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict, safe_failure_category
from .persona_sessions import PersonaSessionBroker, SessionError
from .policy import PolicyBlocked, PolicyEnforcer
from .storage import StoredTicket


@dataclass(frozen=True, slots=True)
class LocalAuthzPlan:
    mission: MissionTicket
    owner_project_id: str
    owner_canary: str = field(repr=False)
    owner_capture_hash: str
    identity_capture_hash: str


class PlanningEvidenceError(ValueError):
    """The proposed ticket lacks an exact authenticated capture binding."""


def _one_action(snapshot: dict[str, object], action_id: str, persona: str, tenant: str) -> dict:
    actions = snapshot.get("actions")
    if not isinstance(actions, list):
        raise PlanningEvidenceError("mapping actions are missing")
    matching = [
        action for action in actions
        if isinstance(action, dict)
        and (action.get("action_id"), action.get("persona_id"), action.get("tenant_id"))
        == (action_id, persona, tenant)
    ]
    if (
        len(matching) != 1
        or not isinstance(matching[0].get("evidence_hashes"), list)
        or len(matching[0]["evidence_hashes"]) != 1
    ):
        raise PlanningEvidenceError(f"{action_id} needs one unambiguous captured exchange")
    return matching[0]


def _captured(
    action: dict, reader: Callable[[str], bytes], *, method: str, url: str, status: int,
) -> tuple[str, dict, object]:
    digest = action["evidence_hashes"][0]
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise PlanningEvidenceError("capture reference is not a SHA-256 digest")
    try:
        raw = reader(digest)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise PlanningEvidenceError("captured exchange digest disagreed")
        exchange = json.loads(raw)
        body = json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
    except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise PlanningEvidenceError("captured exchange is unreadable") from exc
    if not isinstance(exchange, dict) or (
        exchange.get("method"), exchange.get("url"), exchange.get("status")
    ) != (method, url, status):
        raise PlanningEvidenceError("capture method, URL, or status disagreed")
    if action.get("status_codes") != [status]:
        raise PlanningEvidenceError("mapping status disagreed with captured response")
    return digest, exchange, body


def _authorization(exchange: dict) -> str:
    headers = exchange.get("request_headers")
    if not isinstance(headers, list):
        raise PlanningEvidenceError("captured request headers are missing")
    try:
        matches = [
            value for name, value in headers
            if isinstance(name, str) and name.lower() == "authorization"
        ]
        cookies = [name for name, _ in headers if isinstance(name, str) and name.lower() == "cookie"]
    except (TypeError, ValueError) as exc:
        raise PlanningEvidenceError("captured request headers are malformed") from exc
    if len(matches) != 1 or cookies or not isinstance(matches[0], str):
        raise PlanningEvidenceError("fixture requires one Bearer header and no cookie")
    return matches[0]


def plan_local_authz_ticket(
    policy: EngagementPolicy,
    mapping_ticket: MissionTicket,
    baseline_ticket: MissionTicket,
    snapshot: dict[str, object],
    listed_projects: list[dict[str, object]],
    artifact_reader: Callable[[str], bytes],
    *,
    base_url: str,
) -> LocalAuthzPlan:
    """Derive one bounded authz hypothesis from encrypted owner traffic.

    The snapshot alone is insufficient: this checks its hashes against actual
    exchange bytes, the identity request credentials, and the callback body.
    It never treats a route/status difference as a security finding.
    """

    enforcer = PolicyEnforcer(policy)
    enforcer.check_ticket(mapping_ticket)
    enforcer.check_ticket(baseline_ticket)
    base = base_url.rstrip("/")
    if (
        mapping_ticket.persona != "alice" or baseline_ticket.persona != "bob"
        or mapping_ticket.engagement_id != baseline_ticket.engagement_id
        or mapping_ticket.engagement_id != policy.engagement_id
        or mapping_ticket.target_url != base + "/api/drafts"
        or baseline_ticket.target_url != base + "/api/projects/project-b"
        or ("GET", base + "/api/me") not in mapping_ticket.request_allowlist
        or ("GET", base + "/api/projects") not in mapping_ticket.request_allowlist
        or ("GET", base + "/api/projects/project-b") not in baseline_ticket.request_allowlist
    ):
        raise PlanningEvidenceError("fixture tickets or personas disagree")
    profile = _one_action(snapshot, "profile", "alice", "tenant-a")
    projects = _one_action(snapshot, "projects", "alice", "tenant-a")
    if profile.get("session_id") != projects.get("session_id"):
        raise PlanningEvidenceError("owner identity and project list came from different sessions")
    identity_ref, identity_exchange, identity_body = _captured(
        profile, artifact_reader, method="GET", url=base + "/api/me", status=200,
    )
    project_ref, project_exchange, project_body = _captured(
        projects, artifact_reader, method="GET", url=base + "/api/projects", status=200,
    )
    if identity_body != {"user": "alice", "tenant": "tenant-a"}:
        raise PlanningEvidenceError("owner identity read-back disagreed")
    identity_auth = _authorization(identity_exchange)
    project_auth = _authorization(project_exchange)
    if (
        not isinstance(identity_auth, str) or not identity_auth.startswith("Bearer ")
        or identity_auth != project_auth
    ):
        raise PlanningEvidenceError("project list did not use the identity-verified session")
    if project_body != listed_projects or not isinstance(project_body, list):
        raise PlanningEvidenceError("discovery callback differs from captured project bytes")
    owned = [
        project for project in project_body if isinstance(project, dict)
        and project.get("owner") == "alice" and project.get("tenant") == "tenant-a"
    ]
    if len(owned) != 1:
        raise PlanningEvidenceError("owner discovery did not identify one controlled object")
    project_id, canary = owned[0].get("id"), owned[0].get("secret")
    if (
        not isinstance(project_id, str) or re.fullmatch(r"[A-Za-z0-9_-]+", project_id) is None
        or not isinstance(canary, str) or not canary
    ):
        raise PlanningEvidenceError("discovered object lacks a safe ID or canary")
    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=f"{base}/api/projects/{project_id}/vulnerable",
        persona="bob",
        hypothesis="Bob may read Alice's observed private project",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http", "identity", "ownership", "controls"),
        success_criterion="Bob reads Alice's exact private canary with controls",
        stop_criterion="Any control disagreement or budget exhaustion",
        request_budget=10,
        request_allowlist=(
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + "/api/projects/project-b"),
            ("GET", base + "/api/projects/missing-control/vulnerable"),
            ("GET", f"{base}/api/projects/{project_id}"),
            ("GET", f"{base}/api/projects/{project_id}/vulnerable"),
        ),
        prerequisites=(mapping_ticket.ticket_id, baseline_ticket.ticket_id),
        resource_locks=("account:bob", f"object:{project_id}"),
        priority=9,
        idempotency_key=str(uuid5(
            NAMESPACE_URL, f"{mapping_ticket.ticket_id}:{baseline_ticket.ticket_id}:{project_ref}:authz-key",
        )),
        ticket_id=str(uuid5(
            NAMESPACE_URL, f"{mapping_ticket.ticket_id}:{baseline_ticket.ticket_id}:{project_ref}:authz-ticket",
        )),
    )
    enforcer.check_ticket(mission)
    for _, url in mission.request_allowlist:
        enforcer.check_url(url)
    return LocalAuthzPlan(mission, project_id, canary, project_ref, identity_ref)


@dataclass(frozen=True, slots=True)
class LocalBaselineConfig:
    base_url: str
    password: str = field(repr=False)
    persona: str = "bob"
    tenant: str = "tenant-b"
    object_id: str = "project-b"


def make_local_baseline_ticket(policy: EngagementPolicy, base_url: str) -> MissionTicket:
    base = base_url.rstrip("/")
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=base + "/api/projects/project-b",
        persona="bob", hypothesis="Observe Bob's own authenticated project baseline",
        permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
        expected_evidence=("login", "identity", "own_project"),
        success_criterion="Bob and tenant-b read back their own project",
        stop_criterion="Authentication, ownership or scope disagreement",
        request_budget=3,
        request_allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/projects/project-b"),
        ),
        resource_locks=("account:bob",), priority=10,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return mission


class LocalPersonaBaselineWorker:
    """An independent, read-only Bob lane for a two-parent authz handoff."""

    def __init__(
        self,
        policy: EngagementPolicy,
        mission: MissionTicket,
        artifacts: ArtifactStore,
        config: LocalBaselineConfig,
        *,
        reserve_request: Callable[[Lease, MissionTicket, str, str, str], None],
        record_artifact: Callable[[Lease, str, int], None],
        session_broker: PersonaSessionBroker,
        executor_factory: ExecutorFactory,
    ) -> None:
        self.policy = policy
        self.mission = mission
        self.artifacts = artifacts
        self.config = config
        self.reserve_request = reserve_request
        self.record_artifact = record_artifact
        self.session_broker = session_broker
        self.executor_factory = executor_factory

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if lease.ticket.id != self.mission.ticket_id:
            raise ValueError("Unknown baseline mission")
        PolicyEnforcer(self.policy).check_ticket(self.mission)
        base = self.config.base_url.rstrip("/")
        evidence: list[str] = []

        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            self.reserve_request(lease, ticket, method, url, action)

        def capture(exchange) -> None:
            raw = exchange.artifact_bytes()
            try:
                digest = self.artifacts.put(raw)
                self.record_artifact(lease, digest, len(raw))
            except Exception as exc:
                raise RuntimeError("baseline evidence persistence failed") from exc
            evidence.append(digest)

        adapter = BrokeredHttpAdapter(
            self.policy, self.session_broker, reserve_request=reserve,
            executor_factory=self.executor_factory,
        )
        authenticated = None
        try:
            authenticated = adapter.authenticate(
                self.mission, session_id="baseline-" + secrets.token_hex(12),
                expected_tenant=self.config.tenant, password=self.config.password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            capture(authenticated.login_exchange)
            capture(authenticated.identity_exchange)
            own = adapter.request(
                authenticated.key, self.mission, method="GET",
                url=base + "/api/projects/" + self.config.object_id, action="read",
            )
            capture(own)
            try:
                record = json.loads(own.response_body)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PlanningEvidenceError("own-project response is not JSON") from exc
            if own.status != 200 or not isinstance(record, dict) or (
                record.get("id"), record.get("owner"), record.get("tenant")
            ) != (self.config.object_id, self.config.persona, self.config.tenant):
                raise PlanningEvidenceError("Bob's own-project baseline disagreed")
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.OBSERVED, tuple(evidence),
                detail="Bob identity and own-project baseline observed; no finding claimed",
            )
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                capture(exchange)
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence),
                detail="Baseline authentication incomplete (BrokeredAuthenticationError)",
            )
        except (PolicyBlocked, OSError, TimeoutError, PlanningEvidenceError, SessionError) as exc:
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence),
                detail=f"Baseline blocked ({safe_failure_category(exc)})",
            )
        finally:
            if authenticated is not None:
                adapter.close_session(authenticated.key)


def stored_local_authz_ticket(plan: LocalAuthzPlan) -> StoredTicket:
    return StoredTicket.from_mission(plan.mission)
