"""Authenticated local workflow capture with evidence-linked transitions."""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass
from threading import RLock
from typing import Callable

from .artifacts import ArtifactStore
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, SchedulableTicket, WorkerResult, WorkerVerdict, safe_failure_category
from .mapping import CapturedExchange as MappedExchange, PrerequisiteClaim, WorkflowMapper
from .persona_sessions import PersonaSessionBroker
from .policy import PolicyBlocked, PolicyEnforcer
from .workflow_capture import WorkflowRecorder


@dataclass(frozen=True, slots=True)
class LocalWorkflowConfig:
    base_url: str
    owner_password: str
    persona: str = "alice"
    tenant: str = "tenant-a"


class LocalWorkflowWorker:
    def __init__(
        self,
        policy: EngagementPolicy,
        mission: MissionTicket,
        artifacts: ArtifactStore,
        config: LocalWorkflowConfig,
        *,
        reserve_request: Callable[[Lease, MissionTicket, str, str, str], None] | None = None,
        record_artifact: Callable[[Lease, str, int], None] | None = None,
        record_capture: Callable[[Lease, MappedExchange], None] | None = None,
        record_prerequisite: Callable[[Lease, PrerequisiteClaim], None] | None = None,
        new_tickets: tuple[SchedulableTicket, ...] = (),
        derive_tickets: Callable[[list[dict[str, object]]], tuple[SchedulableTicket, ...]] | None = None,
        session_broker: PersonaSessionBroker | None = None,
        executor_factory: ExecutorFactory | None = None,
    ):
        self.policy = policy
        self.mission = mission
        self.config = config
        self.mapper = WorkflowMapper()
        self.artifacts = artifacts
        self.record_artifact = record_artifact
        self.record_capture = record_capture
        self.record_prerequisite = record_prerequisite
        self.reserve_request = reserve_request
        self.new_tickets = new_tickets
        self.derive_tickets = derive_tickets
        self.session_broker = session_broker
        self.executor_factory = executor_factory
        self._lock = RLock()

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return self.mapper.snapshot(persona_id=self.config.persona)

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if lease.ticket.id != self.mission.ticket_id:
            raise ValueError("Unknown workflow mission")
        PolicyEnforcer(self.policy).check_ticket(self.mission)

        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            if self.reserve_request is not None:
                self.reserve_request(lease, ticket, method, url, action)

        client = BrokeredHttpAdapter(
            self.policy, self.session_broker, reserve_request=reserve,
            executor_factory=self.executor_factory,
        )
        base = self.config.base_url.rstrip("/")
        session_id = f"{self.config.persona}-{secrets.token_hex(12)}"
        authenticated = None
        def artifact_callback(digest: str, length: int) -> None:
            if self.record_artifact is not None:
                try:
                    self.record_artifact(lease, digest, length)
                except Exception as exc:
                    raise RuntimeError("workflow artifact persistence failed") from exc

        def capture_callback(mapped: MappedExchange) -> None:
            if self.record_capture is not None:
                try:
                    self.record_capture(lease, mapped)
                except Exception as exc:
                    raise RuntimeError("workflow capture persistence failed") from exc

        recorder = WorkflowRecorder(
            self.artifacts, self.mapper, artifact_callback, capture_callback,
        )
        evidence: list[str] = []

        def request(method: str, path: str, action: str, headers=None, body: bytes = b""):
            if authenticated is None:
                raise ValueError("Workflow session is not authenticated")
            return client.request(
                authenticated.key, self.mission, method=method, url=base + path,
                action=action, headers=headers, body=body,
            )

        def record(exchange, action_id: str, **kwargs):
            with self._lock:
                mapped = recorder.record(
                    exchange, persona_id=self.config.persona, tenant_id=self.config.tenant,
                    session_id=session_id, action_id=action_id,
                    source="local_http", **kwargs,
                )
            evidence.append(mapped.evidence_hash)
            return mapped

        try:
            authenticated = client.authenticate(
                self.mission, session_id=session_id, expected_tenant=self.config.tenant,
                password=self.config.owner_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            record(authenticated.login_exchange, "login")
            record(authenticated.identity_exchange, "profile")
            projects = request("GET", "/api/projects", "read")
            project_list = json.loads(projects.response_body)
            if projects.status != 200 or not isinstance(project_list, list):
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Project list unavailable")
            record(projects, "projects")

            control = request(
                "POST", "/api/drafts/draft-1/submit", "submit_canary",
                {"Content-Type": "application/json", "Idempotency-Key": "control-submit"}, b"{}",
            )
            if control.status != 404:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Missing-draft control disagreed")
            control_capture = record(control, "submit_without_create")

            create = request(
                "POST", "/api/drafts", "create_canary",
                {"Content-Type": "application/json", "Idempotency-Key": self.mission.idempotency_key + "-create"},
                b'{"title":"canary-workflow"}',
            )
            if create.status not in {200, 201}:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Canary draft creation failed")
            draft = json.loads(create.response_body)
            draft_id = draft.get("id")
            if draft_id != "draft-1" or draft.get("owner") != self.config.persona or draft.get("status") != "draft":
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Draft identity or state disagreed")
            created = record(create, "create_draft")
            before = request("GET", f"/api/drafts/{draft_id}", "read")
            if before.status != 200 or json.loads(before.response_body).get("status") != "draft":
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Before-state read-back failed")
            before_capture = record(before, "read_before", object_id=draft_id)
            submit = request(
                "POST", f"/api/drafts/{draft_id}/submit", "submit_canary",
                {"Content-Type": "application/json", "Idempotency-Key": self.mission.idempotency_key + "-submit"}, b"{}",
            )
            if submit.status != 200:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Canary submission failed")
            after = request("GET", f"/api/drafts/{draft_id}", "read")
            if after.status != 200 or json.loads(after.response_body).get("status") != "submitted":
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="After-state read-back failed")
            after_capture = record(after, "read_after", object_id=draft_id)
            submitted = record(
                submit, "submit_draft", object_id=draft_id,
                state_before="draft", state_after="submitted",
                state_before_artifact_id=before_capture.response_artifact_id,
                state_after_artifact_id=after_capture.response_artifact_id,
            )
            claim = PrerequisiteClaim(
                persona_id=self.config.persona, tenant_id=self.config.tenant,
                prerequisite_action_id="create_draft", dependent_action_id="submit_draft",
                status="supported",
                evidence_hashes=(control_capture.evidence_hash, created.evidence_hash, submitted.evidence_hash),
                rationale="Missing draft returned 404; controlled creation enabled submission",
            )
            with self._lock:
                if self.record_prerequisite is not None:
                    try:
                        self.record_prerequisite(lease, claim)
                    except Exception as exc:
                        raise RuntimeError("workflow prerequisite persistence failed") from exc
                self.mapper.add_prerequisite(claim)
            derived = self.derive_tickets(project_list) if self.derive_tickets else ()
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.OBSERVED, tuple(evidence),
                detail="Authenticated draft workflow mapped with before/after read-back",
                new_tickets=self.new_tickets + derived,
            )
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                raw = exchange.artifact_bytes()
                digest = self.artifacts.put(raw)
                artifact_callback(digest, len(raw))
                evidence.append(digest)
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence),
                detail="Workflow authentication incomplete (BrokeredAuthenticationError)",
            )
        except (PolicyBlocked, OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence),
                detail=f"Workflow blocked ({safe_failure_category(exc)})",
            )
        finally:
            if authenticated is not None:
                client.close_session(authenticated.key)
