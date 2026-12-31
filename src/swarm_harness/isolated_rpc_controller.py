"""Controller-owned lease RPC for network-isolated authenticated workers.

The worker receives neither database credentials nor the artifact encryption
key. Every RPC checks the live canonical lease; request grants are issued only
after a durable reservation and are narrowed to one method and exact URL.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
from threading import RLock, Thread
import time
from typing import Mapping

from .auth_discovery import AuthPlan, ObservedProtectedObject, derive_observed_objects
from .authz_worker import build_observed_read_ticket
from .contracts import EngagementPolicy
from .coordination import Lease
from .egress_proxy import ScopedEgressProxy
from .form_login import FormLoginRecipe
from .isolated_form_contract import (
    form_recipe_record, require_form_discovery_mission,
)
from .mapping import CapturedExchange as MappedExchange
from .policy import PolicyBlocked, PolicyEnforcer
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore


_CAPABILITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class LeaseRpcDenied(RuntimeError):
    """The request is not admitted under a current canonical lease."""


@dataclass(slots=True)
class _Session:
    lease: Lease
    mode: str
    password: str = field(repr=False)
    tenant: str
    login_url: str
    identity_url: str
    auth_mode: str
    form_recipe: FormLoginRecipe | None
    descriptor: ObservedProtectedObject | None
    capability_digest: str = field(repr=False)
    grants: dict[str, tuple[str, str, str, str]] = field(default_factory=dict, repr=False)
    uploaded: dict[str, int] = field(default_factory=dict, repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)


class LeaseRpcAuthority:
    def __init__(self, store: PostgresStore, policy: EngagementPolicy,
                 proxy: ScopedEgressProxy, artifacts: SecureArtifactStore) -> None:
        self.store, self.policy, self.proxy, self.artifacts = store, policy, proxy, artifacts
        self._sessions: dict[str, _Session] = {}
        self._lock = RLock()

    def register(
        self, lease: Lease, *, mode: str, password: str, tenant: str,
        login_url: str, identity_url: str, auth_mode: str = "bearer_json",
        form_recipe: FormLoginRecipe | None = None,
        descriptor: ObservedProtectedObject | None = None,
    ) -> str:
        mission = lease.ticket.mission
        if (mode not in {"authenticated_discovery", "observed_read"}
                or not password or not tenant or mission.persona not in self.policy.allowed_personas
                or auth_mode not in {"bearer_json", "cookie_form"}):
            raise LeaseRpcDenied("Worker context is not explicitly supported")
        if auth_mode == "cookie_form":
            if mode != "authenticated_discovery":
                raise LeaseRpcDenied("Form context is limited to authenticated discovery")
            try:
                require_form_discovery_mission(
                    self.policy, lease.ticket, login_url=login_url,
                    identity_url=identity_url, tenant=tenant,
                    password=password, recipe=form_recipe,
                )
            except (ValueError, PolicyBlocked) as exc:
                raise LeaseRpcDenied("Form context differs from the canonical ticket") from exc
        elif form_recipe is not None:
            raise LeaseRpcDenied("Bearer context cannot carry a form recipe")
        if mode == "observed_read" and descriptor is None:
            raise LeaseRpcDenied("Observed read requires an accepted descriptor")
        if mode == "authenticated_discovery" and descriptor is not None:
            raise LeaseRpcDenied("Discovery cannot receive a read descriptor")
        if self.store.current_lease_id(mission.ticket_id, mission) != lease.lease_id:
            raise LeaseRpcDenied("Worker context requires the current canonical lease")
        if descriptor is not None:
            self._assert_descriptor(lease, descriptor, password, tenant, login_url, identity_url)
        token = secrets.token_urlsafe(32)
        session = _Session(
            lease, mode, password, tenant, login_url, identity_url, auth_mode,
            form_recipe, descriptor, hashlib.sha256(token.encode()).hexdigest(),
        )
        with self._lock:
            if lease.lease_id in self._sessions:
                raise LeaseRpcDenied("Lease context is already registered")
            self._sessions[lease.lease_id] = session
        return token

    def _assert_descriptor(
        self, lease: Lease, descriptor: ObservedProtectedObject,
        password: str, tenant: str, login_url: str, identity_url: str,
    ) -> None:
        mission = lease.ticket.mission
        if (mission.persona != descriptor.attacker_persona
                or tenant != descriptor.attacker_tenant
                or mission.target_url != descriptor.candidate_url
                or set(mission.prerequisites) != set(descriptor.source_ticket_ids)):
            raise LeaseRpcDenied("Read descriptor differs from the canonical mission")
        plan = AuthPlan(
            login_url=login_url, identity_url=identity_url,
            tenant_by_persona={mission.persona: tenant},
            password_for_persona=lambda _persona: password,
        )
        if build_observed_read_ticket(self.policy, plan, descriptor).mission != mission:
            raise LeaseRpcDenied("Read descriptor does not rebuild the admitted ticket")
        derived = derive_observed_objects(
            self.store, self.artifacts.get, descriptor.source_ticket_ids,
            owner_persona=descriptor.owner_persona,
            owner_tenant=descriptor.owner_tenant,
            attacker_persona=descriptor.attacker_persona,
            attacker_tenant=descriptor.attacker_tenant,
            policy=self.policy,
        )
        if descriptor not in derived:
            raise LeaseRpcDenied("Read descriptor is not derived from accepted raw captures")

    def _assert_parent_accepted(self, session: _Session, digest: str) -> None:
        descriptor = session.descriptor
        if descriptor is None or digest != descriptor.owner_candidate_ref:
            raise LeaseRpcDenied("Parent artifact is not admitted to this read")
        snapshot = self.store.planning_snapshot(descriptor.source_ticket_ids, limit=200)
        if (len(snapshot.tickets) != len(descriptor.source_ticket_ids)
                or not any(digest in ticket.result_evidence_ids for ticket in snapshot.tickets)):
            raise LeaseRpcDenied("Parent artifact is no longer accepted source evidence")

    def revoke(self, lease_id: str) -> None:
        with self._lock:
            session = self._sessions.pop(lease_id, None)
        if session is not None:
            with session.lock:
                for grant, _method, _url, _action in session.grants.values():
                    self.proxy.revoke_grant(grant)

    def _session(self, ticket_id: str, lease_id: str, capability: str) -> _Session:
        if not isinstance(capability, str) or _CAPABILITY.fullmatch(capability) is None:
            raise LeaseRpcDenied("Missing lease capability")
        with self._lock:
            session = self._sessions.get(lease_id)
        if (session is None or session.lease.ticket.id != ticket_id
                or not secrets.compare_digest(
                    session.capability_digest, hashlib.sha256(capability.encode()).hexdigest(),
                )):
            raise LeaseRpcDenied("Unknown lease capability")
        if self.store.current_lease_id(ticket_id, session.lease.ticket.mission) != lease_id:
            raise LeaseRpcDenied("Lease is expired, stopped, or changed")
        return session

    def dispatch(self, ticket_id: str, lease_id: str, capability: str,
                 operation: str, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise LeaseRpcDenied("RPC payload must be an object")
        session = self._session(ticket_id, lease_id, capability)
        with session.lock:
            # Recheck after acquiring the session lock, so revocation cannot
            # race a request into an already stopped lease.
            self._session(ticket_id, lease_id, capability)
            return self._operate(session, operation, payload)

    def _operate(self, session: _Session, operation: str, payload: dict) -> dict:
        lease = session.lease
        mission = lease.ticket.mission
        if operation == "context":
            if payload:
                raise LeaseRpcDenied("Context request takes no payload")
            auth = {
                "persona": mission.persona, "tenant": session.tenant,
                "password": session.password, "login_url": session.login_url,
                "identity_url": session.identity_url, "mode": session.auth_mode,
            }
            if session.form_recipe is not None:
                auth["form_recipe"] = form_recipe_record(session.form_recipe)
            return {
                "policy": self.policy.to_record(),
                "ticket": {
                    "mission": mission.to_record(),
                    "max_cost_usd": str(lease.ticket.max_cost_usd),
                    "timeout_seconds": lease.ticket.timeout_seconds,
                    "max_attempts": lease.ticket.max_attempts,
                    "replay_safe": lease.ticket.replay_safe,
                },
                "lease_id": lease.lease_id, "owner": lease.owner,
                "attempt": lease.attempt,
                "remaining_seconds": max(0.0, lease.expires_at_monotonic - time.monotonic()),
                "mode": session.mode,
                "auth": auth,
                "descriptor": (
                    {**asdict(session.descriptor), "protected_value": ""}
                    if session.descriptor else None
                ),
            }
        if operation == "reserve":
            if set(payload) != {"method", "url", "action", "reservation_key"}:
                raise LeaseRpcDenied("Exact request reservation fields are required")
            method, url, action, key = (
                payload["method"], payload["url"], payload["action"], payload["reservation_key"],
            )
            if (not all(isinstance(item, str) for item in (method, url, action, key))
                    or not 1 <= len(key) <= 128):
                raise LeaseRpcDenied("Request reservation values are invalid")
            PolicyEnforcer(self.policy).check_request(mission, url, method, action)
            if key in session.grants:
                grant, prior_method, prior_url, prior_action = session.grants[key]
                if (method, url, action) != (prior_method, prior_url, prior_action):
                    raise LeaseRpcDenied("Reservation key was reused for another operation")
                return {"grant": grant, "new": False}
            # Durable budget charge comes first. If grant issuance fails, the
            # reservation remains charged and cannot be replayed as free work.
            new = self.store.reserve_requests(lease, 1, key)
            if not new:
                raise LeaseRpcDenied("Reservation exists without a live one-use grant")
            remaining = lease.expires_at_monotonic - time.monotonic()
            if remaining <= 0:
                raise LeaseRpcDenied("Lease expired after durable reservation")
            expiry = datetime.now(timezone.utc) + timedelta(seconds=min(30.0, remaining))
            grant = self.proxy.issue_grant(
                mission, lease_id=lease.lease_id, expires_at=expiry,
                max_requests=1, operation=(method, url),
            )
            session.grants[key] = (grant, method, url, action)
            return {"grant": grant, "new": True}
        if operation == "artifact_put":
            if set(payload) != {"body_b64"} or not isinstance(payload["body_b64"], str):
                raise LeaseRpcDenied("Bounded artifact bytes are required")
            raw = base64.b64decode(payload["body_b64"], validate=True)
            if len(raw) > 1024 * 1024:
                raise LeaseRpcDenied("Artifact exceeds one MiB")
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json",
                str((self.artifacts.objects / digest).absolute()), False,
                producer_lease=lease,
            )
            session.uploaded[digest] = len(raw)
            return {"sha256": digest}
        if operation == "artifact_assert":
            if set(payload) != {"sha256", "byte_count", "content_type", "redacted"}:
                raise LeaseRpcDenied("Artifact assertion fields disagree")
            digest = payload["sha256"]
            if (not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None
                    or payload["byte_count"] != session.uploaded.get(digest)
                    or payload["content_type"] != "application/json"
                    or payload["redacted"] is not False):
                raise LeaseRpcDenied("Artifact was not produced by this lease")
            return {"accepted": True}
        if operation == "artifact_get_parent":
            digest = payload.get("sha256")
            descriptor = session.descriptor
            if (set(payload) != {"sha256"} or descriptor is None
                    or digest != descriptor.owner_candidate_ref):
                raise LeaseRpcDenied("Parent artifact is not admitted to this read")
            self._assert_parent_accepted(session, digest)
            raw = self.artifacts.get(digest)
            if len(raw) > 1024 * 1024:
                raise LeaseRpcDenied("Parent artifact exceeds one MiB")
            return {"body_b64": base64.b64encode(raw).decode()}
        if operation == "ancestor_depth":
            if set(payload) != {"ticket_id"} or payload["ticket_id"] != mission.ticket_id:
                raise LeaseRpcDenied("Depth query differs from current ticket")
            return {"depth": self.store.ticket_ancestor_depth(mission.ticket_id)}
        if operation == "workflow_record":
            if set(payload) != {"capture"} or not isinstance(payload["capture"], dict):
                raise LeaseRpcDenied("Workflow capture is malformed")
            record = dict(payload["capture"])
            record["observed_at"] = datetime.fromisoformat(record["observed_at"])
            mapped = MappedExchange(**record)
            return {"accepted": self.store.record_workflow_capture(lease, mapped)}
        if operation == "negative_proof":
            if set(payload) != {"baseline_artifacts", "control_artifacts", "tested_artifacts"}:
                raise LeaseRpcDenied("Negative proof fields disagree")
            if session.mode != "observed_read":
                raise LeaseRpcDenied("Only observed-read worker can record a negative proof")
            return {"accepted": self.store.record_negative_proof(
                lease,
                baseline_artifacts=tuple(payload["baseline_artifacts"]),
                control_artifacts=tuple(payload["control_artifacts"]),
                tested_artifacts=tuple(payload["tested_artifacts"]),
            )}
        raise LeaseRpcDenied("Unknown controller RPC operation")


def _handler_type(authority: LeaseRpcAuthority) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            try:
                if self.path != "/rpc" or self.headers.get("Content-Type") != "application/json":
                    raise LeaseRpcDenied("RPC path or type is not admitted")
                size = int(self.headers.get("Content-Length", "0"))
                if not 1 <= size <= 4 * 1024 * 1024:
                    raise LeaseRpcDenied("RPC frame exceeds bounds")
                request = json.loads(self.rfile.read(size))
                if not isinstance(request, dict) or set(request) != {
                    "ticket_id", "lease_id", "operation", "payload",
                }:
                    raise LeaseRpcDenied("RPC envelope is malformed")
                result = authority.dispatch(
                    request["ticket_id"], request["lease_id"],
                    self.headers.get("X-Swarm-Lease-Capability", ""),
                    request["operation"], request["payload"],
                )
                raw, status = json.dumps({"result": result}, sort_keys=True).encode(), 200
            except Exception as exc:
                # Deliberately omit credentials, raw payloads and DB details.
                print("ISOLATED_RPC_DENIAL " + type(exc).__name__, flush=True)
                raw, status = b'{"error":"lease RPC denied"}', 403
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

    return Handler


class LeaseRpcServer:
    def __init__(self, authority: LeaseRpcAuthority) -> None:
        self.server = ThreadingHTTPServer(("0.0.0.0", 8082), _handler_type(authority))
        self.server.daemon_threads = True
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> LeaseRpcServer:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
