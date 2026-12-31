"""Bounded multi-persona capture of authenticated workflow observations.

The caller supplies exact ticket-allowed URLs and permitted actions. This
module neither discovers routes nor turns an access difference into a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
import re
import secrets
from threading import RLock
from typing import Callable, Mapping
from urllib.parse import urlsplit
from uuid import uuid4

from .artifacts import ArtifactStore
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket, utc_now
from .http_executor import CapturedExchange as RawExchange
from .mapping import CapturedExchange, WorkflowMapper
from .persona_sessions import PersonaSessionBroker, SessionKey
from .policy import PolicyEnforcer
from .workflow_capture import WorkflowRecorder

_JSON_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class WorkflowExpectationError(ValueError):
    def __init__(self, reason: str, evidence_hashes: tuple[str, ...]) -> None:
        super().__init__(reason)
        self.evidence_hashes = evidence_hashes


class WorkflowReconciliationRequired(WorkflowExpectationError):
    """A persistent request may have been sent without a confirmed state result.

    ``action_artifact_id`` addresses a protected local raw exchange when one
    was received. It does not imply that lease-bound metadata was committed.
    The request fingerprint allows correlation when no response was captured.
    """

    def __init__(
        self, reason: str, evidence_hashes: tuple[str, ...], *,
        action_request_sha256: str, attempt_id: str,
        action_artifact_id: str | None = None,
        action_capture_id: str | None = None,
    ) -> None:
        super().__init__(reason, evidence_hashes)
        self.action_request_sha256 = action_request_sha256
        self.attempt_id = attempt_id
        self.action_artifact_id = action_artifact_id
        self.action_capture_id = action_capture_id


@dataclass(frozen=True, slots=True)
class WorkflowSession:
    key: SessionKey
    ticket: MissionTicket = field(repr=False)
    tenant_id: str
    identity_evidence_hash: str


@dataclass(frozen=True, slots=True)
class WorkflowCapture:
    mapped: CapturedExchange
    raw: RawExchange = field(repr=False)


@dataclass(frozen=True, slots=True)
class WorkflowTransition:
    """One observed state change; it is not a vulnerability verdict."""

    before: WorkflowCapture
    action: WorkflowCapture
    after: WorkflowCapture
    state_before: str
    state_after: str


@dataclass(frozen=True, slots=True)
class OwnedObjectRead:
    object_id: str
    endpoint: str = field(repr=False)
    owner_persona_id: str
    owner_tenant_id: str
    response_artifact_id: str
    evidence_hash: str
    capture_id: str = field(default_factory=lambda: str(uuid4()))


class AuthenticatedWorkflowCapture:
    """Record exact, policy-admitted traffic in separate proven identities.

    This implementation is limited to loopback fixtures because its JSON
    Bearer parser and local artifact store are not a production credential
    handling boundary.
    """

    def __init__(
        self,
        policy: EngagementPolicy,
        artifacts: ArtifactStore,
        *,
        session_broker: PersonaSessionBroker | None = None,
        reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
        record_artifact: Callable[[str, int], None] | None = None,
        record_capture: Callable[[CapturedExchange], None] | None = None,
        executor_factory: ExecutorFactory | None = None,
    ) -> None:
        self.policy = PolicyEnforcer(policy)
        self.artifacts = artifacts
        self.mapper = WorkflowMapper()
        self.recorder = WorkflowRecorder(artifacts, self.mapper, record_artifact, record_capture)
        self.adapter = BrokeredHttpAdapter(
            policy, session_broker, reserve_request=reserve_request,
            executor_factory=executor_factory,
        )
        self.record_artifact = record_artifact
        self._sessions: dict[SessionKey, WorkflowSession] = {}
        self._session_locks: dict[SessionKey, RLock] = {}
        self._owner_reads: dict[str, OwnedObjectRead] = {}
        self._lock = RLock()

    def open_session(
        self,
        ticket: MissionTicket,
        *,
        tenant_id: str,
        password: str,
        login_url: str,
        identity_url: str,
    ) -> WorkflowSession:
        hostname = urlsplit(login_url).hostname or ""
        try:
            local = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError("Workflow capture login is limited to loopback fixtures")
        self.policy.check_ticket(ticket)
        session_id = f"workflow-{secrets.token_hex(16)}"
        try:
            login = self.adapter.authenticate(
                ticket, session_id=session_id, expected_tenant=tenant_id,
                password=password, login_url=login_url, identity_url=identity_url,
            )
        except BrokeredAuthenticationError as exc:
            evidence: list[str] = []
            for exchange in exc.exchanges:
                raw = exchange.artifact_bytes()
                digest = self.artifacts.put(raw)
                if self.record_artifact is not None:
                    self.record_artifact(digest, len(raw))
                evidence.append(digest)
            raise WorkflowExpectationError(str(exc), tuple(evidence)) from exc
        try:
            with self._lock:
                self.recorder.record(
                    login.login_exchange, persona_id=ticket.persona, tenant_id=tenant_id,
                    session_id=session_id, action_id="login", source="brokered_http",
                )
                identity = self.recorder.record(
                    login.identity_exchange, persona_id=ticket.persona, tenant_id=tenant_id,
                    session_id=session_id, action_id="identity_readback", source="brokered_http",
                )
                session = WorkflowSession(login.key, ticket, tenant_id, identity.evidence_hash)
                self._sessions[login.key] = session
                self._session_locks[login.key] = RLock()
                return session
        except Exception:
            self.adapter.close_session(login.key)
            raise

    def open_supplied_session(
        self,
        ticket: MissionTicket,
        *,
        tenant_id: str,
        identity_url: str,
        bearer_token: str | None = None,
        cookies: Mapping[str, str] | None = None,
        credential_lifetime: timedelta = timedelta(minutes=30),
        csrf_header: str | None = None,
        csrf_token: str | None = None,
    ) -> WorkflowSession:
        """Map a loopback persona after proving supplied credentials on `/api/me`.

        The caller acquires credentials out of band. Their provenance is not
        inferred here, and a failed identity read-back records no ready session.
        """

        hostname = urlsplit(identity_url).hostname or ""
        try:
            local = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError("Workflow capture is limited to loopback fixtures")
        self.policy.check_ticket(ticket)
        session_id = f"workflow-{secrets.token_hex(16)}"
        try:
            adopted = self.adapter.adopt_session(
                ticket, session_id=session_id, expected_tenant=tenant_id,
                identity_url=identity_url, bearer_token=bearer_token,
                cookies=cookies, credential_lifetime=credential_lifetime,
                csrf_header=csrf_header, csrf_token=csrf_token,
            )
        except BrokeredAuthenticationError as exc:
            evidence: list[str] = []
            for exchange in exc.exchanges:
                raw = exchange.artifact_bytes()
                digest = self.artifacts.put(raw)
                if self.record_artifact is not None:
                    self.record_artifact(digest, len(raw))
                evidence.append(digest)
            raise WorkflowExpectationError(str(exc), tuple(evidence)) from exc
        try:
            with self._lock:
                identity = self.recorder.record(
                    adopted.identity_exchange, persona_id=ticket.persona,
                    tenant_id=tenant_id, session_id=session_id,
                    action_id="identity_readback", source="brokered_http",
                )
                session = WorkflowSession(adopted.key, ticket, tenant_id, identity.evidence_hash)
                self._sessions[adopted.key] = session
                self._session_locks[adopted.key] = RLock()
                return session
        except Exception:
            self.adapter.close_session(adopted.key)
            raise

    def open_cookie_fixture_session(
        self,
        ticket: MissionTicket,
        *,
        tenant_id: str,
        password: str,
        login_url: str,
        identity_url: str,
    ) -> WorkflowSession:
        """Capture the fixed loopback cookie login and its identity read-back."""

        self.policy.check_ticket(ticket)
        session_id = f"workflow-{secrets.token_hex(16)}"
        try:
            login = self.adapter.authenticate_cookie_fixture(
                ticket, session_id=session_id, expected_tenant=tenant_id,
                password=password, login_url=login_url, identity_url=identity_url,
            )
        except BrokeredAuthenticationError as exc:
            evidence: list[str] = []
            for exchange in exc.exchanges:
                raw = exchange.artifact_bytes()
                digest = self.artifacts.put(raw)
                if self.record_artifact is not None:
                    self.record_artifact(digest, len(raw))
                evidence.append(digest)
            raise WorkflowExpectationError(str(exc), tuple(evidence)) from exc
        try:
            with self._lock:
                self.recorder.record(
                    login.login_exchange, persona_id=ticket.persona,
                    tenant_id=tenant_id, session_id=session_id,
                    action_id="login", source="brokered_http",
                )
                identity = self.recorder.record(
                    login.identity_exchange, persona_id=ticket.persona,
                    tenant_id=tenant_id, session_id=session_id,
                    action_id="identity_readback", source="brokered_http",
                )
                session = WorkflowSession(login.key, ticket, tenant_id, identity.evidence_hash)
                self._sessions[login.key] = session
                self._session_locks[login.key] = RLock()
                return session
        except Exception:
            self.adapter.close_session(login.key)
            raise

    def close_session(self, session: WorkflowSession) -> None:
        lock = self._session_lock(session)
        with lock:
            with self._lock:
                self._require_session(session)
                self.adapter.close_session(session.key)
                del self._sessions[session.key]
                del self._session_locks[session.key]

    def _require_session(self, session: WorkflowSession) -> None:
        if self._sessions.get(session.key) != session:
            raise ValueError("Unknown or closed workflow session")

    def _session_lock(self, session: WorkflowSession) -> RLock:
        with self._lock:
            self._require_session(session)
            return self._session_locks[session.key]

    def _request(
        self, session: WorkflowSession, *, method: str, url: str, action: str,
        headers: Mapping[str, str] | None, body: bytes,
    ) -> RawExchange:
        with self._session_lock(session):
            self._require_session(session)
            return self.adapter.request(
                session.key, session.ticket, method=method, url=url,
                action=action, headers=headers, body=body,
            )

    def _record(
        self, session: WorkflowSession, raw: RawExchange, action_id: str,
        **context: str | bool | datetime | None,
    ) -> WorkflowCapture:
        with self._lock:
            mapped = self.recorder.record(
                raw, persona_id=session.key.persona_id, tenant_id=session.tenant_id,
                session_id=session.key.session_id, action_id=action_id,
                source="brokered_http", **context,
            )
        return WorkflowCapture(mapped, raw)

    def request(
        self, session: WorkflowSession, *, method: str, url: str, action: str,
        action_id: str, headers: Mapping[str, str] | None = None,
        body: bytes = b"", object_id: str | None = None,
    ) -> WorkflowCapture:
        raw = self._request(
            session, method=method, url=url, action=action, headers=headers, body=body,
        )
        return self._record(session, raw, action_id, object_id=object_id)

    def read_owned_object(
        self, session: WorkflowSession, *, url: str, action: str,
        action_id: str, object_id: str,
    ) -> OwnedObjectRead:
        """Confirm object ID, owner and tenant in this persona's 200 read-back."""
        raw = self._request(session, method="GET", url=url, action=action, headers=None, body=b"")
        try:
            payload = json.loads(raw.response_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        valid = (
            raw.status == 200 and isinstance(payload, dict)
            and payload.get("id") == object_id
            and payload.get("owner") == session.key.persona_id
            and payload.get("tenant") == session.tenant_id
        )
        captured = self._record(
            session, raw, action_id, object_id=object_id,
            owner_persona_id=session.key.persona_id if valid else None,
            owner_tenant_id=session.tenant_id if valid else None,
            owner_response_is_ownership_artifact=valid,
        )
        if not valid:
            raise WorkflowExpectationError(
                "Owner read-back disagreed with the declared object identity",
                (captured.mapped.evidence_hash,),
            )
        with self._lock:
            owned = OwnedObjectRead(
                object_id, url, session.key.persona_id, session.tenant_id,
                captured.mapped.response_artifact_id, captured.mapped.evidence_hash,
                captured.mapped.capture_id,
            )
            self._owner_reads[captured.mapped.capture_id] = owned
        return owned

    def read_object_as(
        self, session: WorkflowSession, owner_read: OwnedObjectRead, *,
        action: str, action_id: str,
    ) -> WorkflowCapture:
        """Capture a second persona's exact request to the owner-read endpoint."""
        with self._lock:
            if self._owner_reads.get(owner_read.capture_id) != owner_read:
                raise ValueError("Owner read-back is not part of this capture session")
            if session.key.persona_id == owner_read.owner_persona_id:
                raise ValueError("Cross-persona read requires a different persona")
        raw = self._request(
            session, method="GET", url=owner_read.endpoint,
            action=action, headers=None, body=b"",
        )
        return self._record(
            session, raw, action_id, object_id=owner_read.object_id,
            owner_persona_id=owner_read.owner_persona_id,
            owner_tenant_id=owner_read.owner_tenant_id,
            ownership_artifact_id=owner_read.response_artifact_id,
        )

    def observe_state_transition(
        self,
        session: WorkflowSession,
        *,
        object_id: str,
        read_url: str,
        mutation_method: str,
        mutation_url: str,
        mutation_action: str,
        mutation_action_id: str,
        expected_before: str,
        expected_after: str,
        resource_lock: str,
        state_field: str = "status",
        object_field: str = "id",
        owner_field: str = "owner",
        tenant_field: str = "tenant",
        read_action: str = "read",
        mutation_headers: Mapping[str, str] | None = None,
        mutation_body: bytes = b"",
        success_statuses: tuple[int, ...] = (200, 201, 204),
    ) -> WorkflowTransition:
        """Record one controlled before/action/after under an owned session.

        The exact URLs, method, actions and resource lock must already be on
        the mission ticket. A successful response alone does not establish a
        transition: fresh read-backs must agree on object, owner, tenant and
        the declared state field. This records workflow behavior only.
        """

        for value, name in ((object_id, "object_id"), (read_url, "read_url"),
                            (mutation_url, "mutation_url"), (mutation_action_id, "mutation_action_id"),
                            (resource_lock, "resource_lock")):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        for name in (state_field, object_field, owner_field, tenant_field):
            if not _JSON_FIELD.fullmatch(name):
                raise ValueError("read-back fields must be top-level JSON names")
        if (not isinstance(expected_before, str) or not isinstance(expected_after, str)
                or not expected_before or not expected_after or expected_before == expected_after):
            raise ValueError("distinct non-empty expected states are required")
        if mutation_method not in {"POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("state-changing method must be explicit")
        if not success_statuses or any(type(status) is not int or status < 200 or status > 299 for status in success_statuses):
            raise ValueError("success statuses must be explicit HTTP 2xx values")
        if not session.ticket.persistent_action or resource_lock not in session.ticket.resource_locks:
            raise ValueError("state-changing observation requires a persistent ticket and its exact resource lock")
        # A local scope/action/allowlist rejection is definite before dispatch.
        # Once the brokered mutation is attempted, even PolicyBlocked may come
        # from a relay after the target received the request.
        self.policy.check_request(session.ticket, mutation_url, mutation_method, mutation_action)

        def state(raw: RawExchange) -> str:
            try:
                payload = json.loads(raw.response_body)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("state read-back was not JSON") from exc
            if (raw.status != 200 or not isinstance(payload, dict)
                    or payload.get(object_field) != object_id
                    or payload.get(owner_field) != session.key.persona_id
                    or payload.get(tenant_field) != session.tenant_id
                    or not isinstance(payload.get(state_field), str)):
                raise ValueError("state read-back disagreed on object, identity or field")
            return payload[state_field]

        with self._session_lock(session):
            before_raw = self._request(
                session, method="GET", url=read_url, action=read_action,
                headers=None, body=b"",
            )
            try:
                before_value = state(before_raw)
            except ValueError as exc:
                before_capture = self._record(session, before_raw, "state_before", object_id=object_id)
                raise WorkflowExpectationError(str(exc), (before_capture.mapped.evidence_hash,)) from exc
            before_capture = self._record(
                session, before_raw, "state_before", object_id=object_id,
                owner_persona_id=session.key.persona_id,
                owner_tenant_id=session.tenant_id,
                owner_response_is_ownership_artifact=True,
            )
            if before_value != expected_before:
                raise WorkflowExpectationError(
                    "Before-state read-back disagreed; mutation was not sent",
                    (before_capture.mapped.evidence_hash,),
                )

            attempt_id = uuid4().hex
            header_digest = hashlib.sha256(json.dumps(
                sorted((name.lower(), value) for name, value in (mutation_headers or {}).items()),
                separators=(",", ":"),
            ).encode()).hexdigest()
            request_fingerprint = hashlib.sha256(json.dumps(
                {
                    "ticket_id": session.ticket.ticket_id,
                    "session_id": session.key.session_id,
                    "attempt_id": attempt_id,
                    "method": mutation_method,
                    "url": mutation_url,
                    "body_sha256": hashlib.sha256(mutation_body).hexdigest(),
                    "headers_sha256": header_digest,
                }, sort_keys=True,
            ).encode()).hexdigest()
            action_raw: RawExchange | None = None

            def reconciliation(
                reason: str, evidence_hashes: tuple[str, ...],
                action_capture: WorkflowCapture | None = None,
            ) -> WorkflowReconciliationRequired:
                # The raw response may have arrived even if its lease callback
                # failed. Keep its exact bytes in the protected local store;
                # the caller must still reconcile durable capture metadata.
                local_artifact_id = None
                if action_raw is not None:
                    try:
                        local_artifact_id = self.artifacts.put(action_raw.artifact_bytes())
                    except Exception:
                        pass
                return WorkflowReconciliationRequired(
                    reason, evidence_hashes,
                    action_request_sha256=request_fingerprint,
                    attempt_id=attempt_id,
                    action_artifact_id=local_artifact_id,
                    action_capture_id=(
                        action_capture.mapped.capture_id if action_capture is not None else None
                    ),
                )

            try:
                action_raw = self._request(
                    session, method=mutation_method, url=mutation_url,
                    action=mutation_action, headers=mutation_headers, body=mutation_body,
                )
            except Exception as exc:
                raise reconciliation(
                    "Mutation response unavailable; persistent action requires reconciliation",
                    (before_capture.mapped.evidence_hash,),
                ) from exc
            action_at = utc_now()

            def capture_action(**context: str | None) -> WorkflowCapture:
                try:
                    return self._record(
                        session, action_raw, mutation_action_id,
                        object_id=object_id, observed_at=action_at, **context,
                    )
                except Exception as exc:
                    raise reconciliation(
                        "Mutation capture could not be committed; persistent action requires reconciliation",
                        (before_capture.mapped.evidence_hash,),
                    ) from exc

            try:
                after_raw = self._request(
                    session, method="GET", url=read_url, action=read_action,
                    headers=None, body=b"",
                )
            except Exception as exc:
                action_capture = capture_action()
                raise reconciliation(
                    "After-state read-back unavailable; persistent action requires reconciliation",
                    (before_capture.mapped.evidence_hash, action_capture.mapped.evidence_hash),
                    action_capture,
                ) from exc
            try:
                after_value = state(after_raw)
            except ValueError as exc:
                action_capture = capture_action()
                evidence = (before_capture.mapped.evidence_hash, action_capture.mapped.evidence_hash)
                try:
                    after_capture = self._record(session, after_raw, "state_after", object_id=object_id)
                    evidence += (after_capture.mapped.evidence_hash,)
                except Exception as capture_exc:
                    raise reconciliation(
                        f"{exc}; after-state capture could not be committed and requires reconciliation",
                        evidence, action_capture,
                    ) from capture_exc
                raise reconciliation(
                    f"{exc}; persistent action requires reconciliation",
                    evidence, action_capture,
                ) from exc
            try:
                after_capture = self._record(
                    session, after_raw, "state_after", object_id=object_id,
                    owner_persona_id=session.key.persona_id,
                    owner_tenant_id=session.tenant_id,
                    owner_response_is_ownership_artifact=True,
                )
            except Exception as exc:
                action_capture = capture_action()
                raise reconciliation(
                    "After-state capture could not be committed; persistent action requires reconciliation",
                    (before_capture.mapped.evidence_hash, action_capture.mapped.evidence_hash),
                    action_capture,
                ) from exc
            if action_raw.status not in success_statuses or after_value != expected_after:
                action_capture = capture_action()
                evidence = (before_capture.mapped.evidence_hash,
                            action_capture.mapped.evidence_hash,
                            after_capture.mapped.evidence_hash)
                raise reconciliation(
                    "Action result and after-state disagree; persistent action requires reconciliation",
                    evidence, action_capture,
                )
            action_capture = capture_action(
                state_before=before_value, state_after=after_value,
                state_before_artifact_id=before_capture.mapped.response_artifact_id,
                state_after_artifact_id=after_capture.mapped.response_artifact_id,
            )
            return WorkflowTransition(
                before_capture, action_capture, after_capture, before_value, after_value,
            )

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return self.mapper.snapshot()
