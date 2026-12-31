"""Leased, relay-bound local worker for one controlled draft transition.

This worker exercises the authenticated mapping contract on a fresh loopback
fixture. It does not discover arbitrary workflows or submit security findings.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re
import time
from urllib.parse import urlsplit
from uuid import uuid4

from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .egress_proxy import ScopedEgressProxy
from .mapping import CapturedExchange
from .policy import PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore
from .workflow_mapping_session import (
    AuthenticatedWorkflowCapture, WorkflowReconciliationRequired,
)


@dataclass(frozen=True, slots=True)
class LocalDraftTransitionPlan:
    base_url: str
    owner_password: str = field(repr=False)
    persona: str = "alice"
    tenant: str = "tenant-a"
    expected_object_id: str = "draft-1"
    object_lock: str = "draft:draft-1"

    def __post_init__(self) -> None:
        parsed = urlsplit(self.base_url)
        try:
            loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
        except ValueError:
            loopback = False
        if (parsed.scheme != "http" or not loopback or not parsed.port
                or parsed.username or parsed.password or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment):
            raise ValueError("local transition worker requires a loopback HTTP target")
        if not self.owner_password or not self.persona or not self.tenant:
            raise ValueError("local transition worker requires one declared persona and tenant")
        if (not re.fullmatch(r"[A-Za-z0-9._-]+", self.expected_object_id)
                or not self.object_lock):
            raise ValueError("local transition worker requires an exact object and lock")


class LocalDraftTransitionWorker:
    """Use a live lease, protected artifacts and strict scoped relay for mapping."""

    def __init__(
        self, policy: EngagementPolicy, mission: MissionTicket,
        plan: LocalDraftTransitionPlan, store: PostgresStore,
        artifacts: SecureArtifactStore, proxy: ScopedEgressProxy,
    ) -> None:
        if not proxy.requires_grant:
            raise ValueError("transition worker requires strict lease-bound egress grants")
        if (policy.engagement_id != mission.engagement_id
                or store.engagement_id != mission.engagement_id
                or mission.persona != plan.persona
                or not mission.persistent_action
                or plan.object_lock not in mission.resource_locks
                or f"account:{plan.persona}" not in mission.resource_locks):
            raise ValueError("transition worker requires its canonical persistent mission and lock")
        base = plan.base_url.rstrip("/")
        required = {
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("POST", base + "/api/drafts"),
            ("GET", base + f"/api/drafts/{plan.expected_object_id}"),
            ("POST", base + f"/api/drafts/{plan.expected_object_id}/submit"),
        }
        if not required.issubset(set(mission.request_allowlist)):
            raise ValueError("transition mission lacks an exact local workflow allowlist")
        self.policy = policy
        self.mission = mission
        self.plan = plan
        self.store = store
        self.artifacts = artifacts
        self.proxy = proxy

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if (lease.ticket.id != self.mission.ticket_id
                or lease.ticket.mission != self.mission
                or lease.ticket.replay_safe
                or self.store.current_lease_id(self.mission.ticket_id, self.mission) != lease.lease_id):
            raise ValueError("transition worker requires its live non-replayable lease")
        PolicyEnforcer(self.policy).check_ticket(self.mission)
        remaining = lease.expires_at_monotonic - time.monotonic()
        if remaining <= 0:
            raise ValueError("transition lease expired before egress grant")
        token = self.proxy.issue_grant(
            self.mission,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=remaining),
            lease_id=lease.lease_id,
        )
        base = self.plan.base_url.rstrip("/")
        registered: list[str] = []
        session = None
        attempted_persistent_action = False

        def reserve(ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            if ticket != self.mission or not self.store.reserve_requests(lease, 1, uuid4().hex):
                raise ValueError("transition request reservation was not committed")

        def record_artifact(digest: str, size: int) -> None:
            self.store.record_artifact(
                digest, size, "application/json", str(self.artifacts.objects / digest),
                False, producer_lease=lease,
            )
            registered.append(digest)

        def record_capture(mapped: CapturedExchange) -> None:
            self.store.record_workflow_capture(lease, mapped)

        def executor_factory(enforcer, reserve_request, auth_guard):
            return ProxiedHttpExecutor(
                enforcer, self.proxy, reserve_request=reserve_request,
                grant_for_ticket=lambda ticket: token if ticket == self.mission else "",
                auth_guard=auth_guard,
            )

        def evidence() -> tuple[str, ...]:
            # Only artifacts successfully registered under this lease can enter
            # a durable worker result. Local fallback bytes are not enough.
            return tuple(dict.fromkeys(registered))

        try:
            capture = AuthenticatedWorkflowCapture(
                self.policy, self.artifacts, reserve_request=reserve,
                record_artifact=record_artifact, record_capture=record_capture,
                executor_factory=executor_factory,
            )
            session = capture.open_session(
                self.mission, tenant_id=self.plan.tenant,
                password=self.plan.owner_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            attempted_persistent_action = True
            created = capture.request(
                session, method="POST", url=base + "/api/drafts",
                action="create_canary", action_id="create_draft",
                headers={
                    "Content-Type": "application/json",
                    "Idempotency-Key": self.mission.idempotency_key + "-create",
                },
                body=b'{"title":"canary-controlled-transition"}',
            )
            try:
                payload = json.loads(created.raw.response_body)
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = None
            if (created.raw.status != 201 or not isinstance(payload, dict)
                    or payload.get("id") != self.plan.expected_object_id
                    or payload.get("owner") != self.plan.persona
                    or payload.get("tenant") != self.plan.tenant
                    or payload.get("status") != "draft"):
                return WorkerResult(
                    self.mission.ticket_id, WorkerVerdict.INCOMPLETE, evidence(),
                    detail="Canary creation disagreed; persistent target state requires reconciliation",
                )
            capture.observe_state_transition(
                session, object_id=self.plan.expected_object_id,
                read_url=base + f"/api/drafts/{self.plan.expected_object_id}",
                mutation_method="POST",
                mutation_url=base + f"/api/drafts/{self.plan.expected_object_id}/submit",
                mutation_action="submit_canary", mutation_action_id="submit_draft",
                expected_before="draft", expected_after="submitted",
                resource_lock=self.plan.object_lock,
                mutation_headers={
                    "Content-Type": "application/json",
                    "Idempotency-Key": self.mission.idempotency_key + "-submit",
                },
                mutation_body=b"{}",
            )
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.OBSERVED, evidence(),
                detail="Controlled local draft transition observed with owner and state read-backs",
            )
        except WorkflowReconciliationRequired as exc:
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.INCOMPLETE, evidence(),
                detail=("Persistent action requires reconciliation; attempt "
                        + exc.attempt_id + " request sha256 " + exc.action_request_sha256),
            )
        except Exception:
            return WorkerResult(
                self.mission.ticket_id,
                WorkerVerdict.INCOMPLETE if attempted_persistent_action else WorkerVerdict.BLOCKED,
                evidence(),
                detail=("Local workflow incomplete after persistent action"
                        if attempted_persistent_action else "Local workflow blocked before mutation"),
            )
        finally:
            try:
                if session is not None:
                    capture.close_session(session)
            finally:
                self.proxy.revoke_grant(token)
