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
from .account_acquisition import (
    AccountRpcContext, BootstrapState, _ticket as account_ticket,
    assess_account_bootstrap,
)
from .anonymous_bootstrap import require_bootstrap_ticket, validate_redacted_bootstrap_artifact
from .authz_worker import build_observed_read_ticket
from .authz_verifier import build_observed_read_verifier_ticket
from .contracts import CandidateStatus, EngagementPolicy
from .coordination import Lease
from .egress_proxy import ScopedEgressProxy
from .form_login import FormLoginRecipe
from .html_discovery import (
    ApprovedReadRoute, RouteTier, derived_read_ticket, html_seed,
)
from .isolated_form_contract import (
    form_recipe_record, require_form_discovery_mission, require_form_html_mission,
)
from .mapping import CapturedExchange as MappedExchange
from .policy import PolicyBlocked, PolicyEnforcer
from .relay_digest_journal import GrantBinding, RelayDigestJournal, RelayEvidenceMismatch
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore
from .verifier_followup import ProofReadyCandidate


_CAPABILITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ACCOUNT_HEADER_NAMES = frozenset({
    "authorization", "cache-control", "connection", "content-length",
    "content-type", "date", "host", "server", "vary", "x-bug-bounty",
    "x-swarm-egress-pinned-ip",
})


def _validate_account_redaction(raw: bytes, session: _Session) -> None:
    """Reject secret-bearing uploads from a local account-phase container."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate artifact field")
            value[key] = item
        return value

    def headers(value: object) -> None:
        if (not isinstance(value, list)
                or any(not isinstance(row, list) or len(row) != 2
                       or not isinstance(row[0], str)
                       or re.fullmatch(r"[A-Za-z0-9-]{1,64}", row[0]) is None
                       or row[0].lower() not in _ACCOUNT_HEADER_NAMES
                       or row[1] != "[REDACTED]" for row in value)):
            raise ValueError("account headers were not redacted")

    def body(value: object, *, response: bool) -> None:
        if not isinstance(value, str):
            raise ValueError("account body encoding is invalid")
        decoded = base64.b64decode(value, validate=True)
        if decoded in {b"", b"[REDACTED]"}:
            return
        if response and session.mode == "account_identity":
            try:
                summary = json.loads(decoded, object_pairs_hook=unique)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("account identity summary is malformed") from exc
            if summary == {"user": session.lease.ticket.mission.persona,
                           "tenant": session.tenant}:
                return
        raise ValueError("account body contains unredacted fields")

    try:
        row = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(row, dict):
            raise ValueError("account artifact is not an object")
        mission = session.lease.ticket.mission
        if set(row) == {"method", "url", "headers", "body_b64"}:
            if (row["method"], row["url"]) not in mission.request_allowlist:
                raise ValueError("account request artifact differs from ticket")
            headers(row["headers"])
            body(row["body_b64"], response=False)
        elif set(row) == {"status", "headers", "body_b64"}:
            if type(row["status"]) is not int or not 100 <= row["status"] <= 599:
                raise ValueError("account response status is invalid")
            headers(row["headers"])
            body(row["body_b64"], response=True)
        elif set(row) == {
            "method", "url", "request_headers", "request_body_b64", "status",
            "response_headers", "response_body_b64", "pinned_ip",
        }:
            if ((row["method"], row["url"]) not in mission.request_allowlist
                    or type(row["status"]) is not int
                    or not 100 <= row["status"] <= 599
                    or not isinstance(row["pinned_ip"], str)
                    or (row["pinned_ip"] and
                        re.fullmatch(r"[0-9A-Fa-f:.]{1,39}", row["pinned_ip"]) is None)):
                raise ValueError("account exchange differs from ticket")
            headers(row["request_headers"])
            headers(row["response_headers"])
            body(row["request_body_b64"], response=False)
            body(row["response_body_b64"], response=True)
        else:
            raise ValueError("account artifact schema is invalid")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise LeaseRpcDenied("Account artifact is not safely redacted") from exc


class LeaseRpcDenied(RuntimeError):
    """The request is not admitted under a current canonical lease."""


@dataclass(frozen=True, slots=True)
class HtmlSourceRef:
    source_ticket_id: str
    source_artifact_id: str
    tier: RouteTier

    def __post_init__(self) -> None:
        if (not self.source_ticket_id or _DIGEST.fullmatch(self.source_artifact_id) is None
                or not isinstance(self.tier, RouteTier)):
            raise ValueError("HTML source reference is malformed")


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
    owner_auth: tuple[str, str, str] | None = field(default=None, repr=False)
    account_context: AccountRpcContext | None = field(default=None, repr=False)
    grants: dict[str, tuple[str, str, str, str]] = field(default_factory=dict, repr=False)
    uploaded: dict[str, int] = field(default_factory=dict, repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)


class LeaseRpcAuthority:
    def __init__(self, store: PostgresStore, policy: EngagementPolicy,
                 proxy: ScopedEgressProxy, artifacts: SecureArtifactStore,
                 *, relay_journal: RelayDigestJournal | None = None,
                 observed_read_verifier_floor: int = 0) -> None:
        if relay_journal is not None and getattr(proxy, "digest_journal", None) is not relay_journal:
            raise ValueError("RPC authority and relay must share the same digest journal")
        if type(observed_read_verifier_floor) is not int or observed_read_verifier_floor not in {0, 10}:
            raise ValueError("Observed-read verifier floor must be disabled or ten requests")
        if observed_read_verifier_floor and type(store) is not PostgresStore:
            raise ValueError("Observed-read verifier floor requires durable PostgreSQL authority")
        self.store, self.policy, self.proxy, self.artifacts = store, policy, proxy, artifacts
        self.relay_journal = relay_journal
        self.observed_read_verifier_floor = observed_read_verifier_floor
        self._sessions: dict[str, _Session] = {}
        self._lock = RLock()

    def register_account(self, lease: Lease, *, context: AccountRpcContext,
                         password: str) -> str:
        """Mint one local account-phase capability without exposing mailbox access."""

        mission = lease.ticket.mission
        if (type(context) is not AccountRpcContext or not password
                or self.relay_journal is not None
                or assess_account_bootstrap(self.policy, context.recipe).state is not BootstrapState.READY):
            raise LeaseRpcDenied("Account RPC is limited to a reviewed local recipe")
        expected_url = {
            "register": context.recipe.register_url,
            "verify": context.recipe.verify_url,
            "identity": context.recipe.identity_url,
        }[context.phase]
        try:
            expected = account_ticket(
                self.policy, mission.persona, expected_url, context.phase,
                mission.prerequisites, context.recipe,
            )
        except (ValueError, PolicyBlocked) as exc:
            raise LeaseRpcDenied("Account phase cannot be derived from policy") from exc
        if (lease.ticket != expected
                or self.store.current_lease_id(mission.ticket_id, mission) != lease.lease_id):
            raise LeaseRpcDenied("Account phase differs from its current canonical lease")
        token = secrets.token_urlsafe(32)
        session = _Session(
            lease, "account_" + context.phase, password,
            context.recipe.expected_tenant, context.recipe.login_url,
            context.recipe.identity_url, "bearer_json", None, None,
            hashlib.sha256(token.encode()).hexdigest(),
            account_context=context,
        )
        with self._lock:
            if lease.lease_id in self._sessions:
                raise LeaseRpcDenied("Account lease context is already registered")
            self._sessions[lease.lease_id] = session
        return token

    def register(
        self, lease: Lease, *, mode: str, password: str, tenant: str,
        login_url: str, identity_url: str, auth_mode: str = "bearer_json",
        form_recipe: FormLoginRecipe | None = None,
        descriptor: ObservedProtectedObject | None = None,
        html_source: HtmlSourceRef | None = None,
    ) -> str:
        mission = lease.ticket.mission
        if (mode not in {"authenticated_discovery", "observed_read", "html_resource_capture"}
                or not password or not tenant or mission.persona not in self.policy.allowed_personas
                or auth_mode not in {"bearer_json", "cookie_form"}):
            raise LeaseRpcDenied("Worker context is not explicitly supported")
        if auth_mode == "cookie_form":
            if mode not in {"authenticated_discovery", "html_resource_capture"}:
                raise LeaseRpcDenied("Form context is limited to discovery and HTML capture")
            try:
                validator = (require_form_discovery_mission if mode == "authenticated_discovery"
                             else require_form_html_mission)
                validator(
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
        if mode == "html_resource_capture" and descriptor is not None:
            raise LeaseRpcDenied("HTML capture cannot receive a read descriptor")
        if mode != "html_resource_capture" and html_source is not None:
            raise LeaseRpcDenied("Only HTML capture can receive an HTML source")
        if self.store.current_lease_id(mission.ticket_id, mission) != lease.lease_id:
            raise LeaseRpcDenied("Worker context requires the current canonical lease")
        if descriptor is not None:
            self._assert_descriptor(lease, descriptor, password, tenant, login_url, identity_url)
        if mode == "html_resource_capture":
            self._assert_html_source(lease, html_source, password, tenant,
                                     login_url, identity_url, auth_mode, form_recipe)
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

    def register_verifier(
        self, lease: Lease, *, plan: AuthPlan,
        descriptor: ObservedProtectedObject, candidate: ProofReadyCandidate,
    ) -> str:
        """Give a current verifier lease two transient persona contexts.

        The container gets neither a credential file nor the artifact key.
        Its output is only capture refs; PostgreSQL decides proof on the host.
        """

        mission = lease.ticket.mission
        assigned = None
        cursor = None
        for _page_index in range(16):
            page = self.store.list_candidates_ready_for_verification(
                after_candidate_id=cursor, limit=256,
            )
            assigned = next((row for row in page
                             if row.candidate_id == candidate.candidate_id), None)
            if assigned is not None or len(page) < 256:
                break
            cursor = page[-1].candidate_id
        if (plan.mode != "bearer_json"
                or assigned is None
                or assigned.assigned_verifier_ticket_id != mission.ticket_id
                or assigned.assigned_verifier_worker_id != lease.owner
                or assigned.hunter_ticket_id != candidate.hunter_ticket_id
                or candidate.hunter_ticket_id not in mission.prerequisites
                or self.store.candidate_status(candidate.candidate_id)
                    is not CandidateStatus.NEEDS_VERIFICATION
                or self.store.current_lease_id(mission.ticket_id, mission) != lease.lease_id):
            raise LeaseRpcDenied("Verifier context lacks a current candidate and lease")
        try:
            if (candidate.hunter_ticket_id != build_observed_read_ticket(
                    self.policy, plan, descriptor,
                ).id
                    or build_observed_read_verifier_ticket(
                    self.policy, plan, descriptor, candidate, mission.ticket_id,
                ).mission != mission
                    or descriptor not in derive_observed_objects(
                        self.store, self.artifacts.get, descriptor.source_ticket_ids,
                        owner_persona=descriptor.owner_persona,
                        owner_tenant=descriptor.owner_tenant,
                        attacker_persona=descriptor.attacker_persona,
                        attacker_tenant=descriptor.attacker_tenant,
                        policy=self.policy,
                    )):
                raise LeaseRpcDenied("Verifier route differs from accepted discovery")
            owner_password = plan.password_for_persona(descriptor.owner_persona)
            peer_password = plan.password_for_persona(descriptor.attacker_persona)
        except (ValueError, KeyError, PolicyBlocked) as exc:
            raise LeaseRpcDenied("Verifier auth or observed route cannot be rederived") from exc
        if not owner_password or not peer_password:
            raise LeaseRpcDenied("Verifier lacks two controller credentials")
        token = secrets.token_urlsafe(32)
        session = _Session(
            lease, "observed_read_verifier", peer_password,
            descriptor.attacker_tenant, plan.login_url, plan.identity_url,
            "bearer_json", None, descriptor,
            hashlib.sha256(token.encode()).hexdigest(),
            (descriptor.owner_persona, descriptor.owner_tenant, owner_password),
        )
        with self._lock:
            if lease.lease_id in self._sessions:
                raise LeaseRpcDenied("Verifier lease context is already registered")
            self._sessions[lease.lease_id] = session
        return token

    def register_anonymous(self, lease: Lease) -> str:
        """Mint a no-credential capability for one canonical public GET seed."""

        mission = lease.ticket.mission
        try:
            require_bootstrap_ticket(self.policy, lease.ticket)
        except (ValueError, PolicyBlocked) as exc:
            raise LeaseRpcDenied("Anonymous bootstrap ticket differs from policy") from exc
        if self.store.current_lease_id(mission.ticket_id, mission) != lease.lease_id:
            raise LeaseRpcDenied("Anonymous bootstrap requires the current canonical lease")
        token = secrets.token_urlsafe(32)
        session = _Session(
            lease, "anonymous_bootstrap", "", "", "", "", "none", None, None,
            hashlib.sha256(token.encode()).hexdigest(),
        )
        with self._lock:
            if lease.lease_id in self._sessions:
                raise LeaseRpcDenied("Lease context is already registered")
            self._sessions[lease.lease_id] = session
        return token

    def _assert_html_source(
        self, lease: Lease, source: HtmlSourceRef | None,
        password: str, tenant: str, login_url: str, identity_url: str,
        auth_mode: str, form_recipe: FormLoginRecipe | None,
    ) -> None:
        mission = lease.ticket.mission
        plan = AuthPlan(
            login_url=login_url, identity_url=identity_url,
            tenant_by_persona={mission.persona: tenant},
            password_for_persona=lambda _persona: password,
            mode=auth_mode, form_recipe=form_recipe,
        )
        durable = self.store.route_validation_admission(mission.ticket_id)
        try:
            if source is None:
                if durable is not None or html_seed(
                    self.policy, plan, mission.persona, mission.target_url,
                ) != lease.ticket:
                    raise LeaseRpcDenied("HTML seed differs from the canonical admission")
                return
            if (durable is None or durable["ticket"] != lease.ticket
                    or durable["source_ticket_id"] != source.source_ticket_id
                    or durable["source_artifact_id"] != source.source_artifact_id
                    or durable["tier"] != source.tier.value):
                raise LeaseRpcDenied("HTML route source differs from durable admission")
            reason = ("Validate JS-inferred route" if source.tier is RouteTier.INFERRED_JS
                      else "Validate HTML-advertised route")
            expected, candidate = derived_read_ticket(
                self.store, self.artifacts.get, self.policy, plan,
                ApprovedReadRoute(source.source_ticket_id, source.source_artifact_id,
                                  mission.target_url, reason),
            )
            if candidate.tier is not source.tier or expected != lease.ticket:
                raise LeaseRpcDenied("HTML route differs from accepted raw capture")
        except (ValueError, PolicyBlocked) as exc:
            if isinstance(exc, LeaseRpcDenied):
                raise
            raise LeaseRpcDenied("HTML route cannot be rederived from accepted evidence") from exc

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

    def _assert_relay_evidence(self, session: _Session, refs: tuple[str, ...]) -> None:
        """Require every isolated HTTP result ref to match this lease's relay."""

        if self.relay_journal is None:
            return
        if len(refs) > 100 or any(
            not isinstance(ref, str) or _DIGEST.fullmatch(ref) is None
            or ref not in session.uploaded for ref in refs
        ):
            raise LeaseRpcDenied("Result evidence was not uploaded by this lease")
        grants = tuple(
            GrantBinding(token, key, method, url)
            for key, (token, method, url, _action) in session.grants.items()
        )
        for ref in set(refs):
            try:
                self.relay_journal.verify_exchange(
                    ticket_id=session.lease.ticket.id,
                    lease_id=session.lease.lease_id,
                    evidence_hash=ref, capture_bytes=self.artifacts.get(ref),
                    grants=grants,
                )
            except (RelayEvidenceMismatch, OSError, ValueError, KeyError) as exc:
                raise LeaseRpcDenied("Result evidence lacks matching relay bytes") from exc

    def assert_relay_result_evidence(self, lease: Lease, refs: tuple[str, ...]) -> None:
        """Check a completed RPC worker result before coordinator commit."""

        if self.relay_journal is None:
            return
        with self._lock:
            session = self._sessions.get(lease.lease_id)
        if session is None or session.lease.ticket.id != lease.ticket.id:
            raise LeaseRpcDenied("Result lacks a current isolated session")
        with session.lock:
            if self.store.current_lease_id(lease.ticket.id, lease.ticket.mission) != lease.lease_id:
                raise LeaseRpcDenied("Result lease is expired, stopped, or changed")
            self._assert_relay_evidence(session, refs)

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
            auth = None
            if session.mode != "anonymous_bootstrap":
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
                "owner_auth": (
                    {"persona": session.owner_auth[0],
                     "tenant": session.owner_auth[1],
                     "password": session.owner_auth[2]}
                    if session.owner_auth else None
                ),
                "account": (
                    {
                        "recipe": asdict(session.account_context.recipe),
                        "phase": session.account_context.phase,
                        "alias": session.account_context.alias,
                        "otp": session.account_context.otp,
                    } if session.account_context else None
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
            if self.observed_read_verifier_floor:
                new = self.store.reserve_requests(
                    lease, 1, key,
                    observed_read_verifier_floor=self.observed_read_verifier_floor,
                )
            else:
                new = self.store.reserve_requests(lease, 1, key)
            if not new:
                raise LeaseRpcDenied("Reservation exists without a live one-use grant")
            remaining = lease.expires_at_monotonic - time.monotonic()
            if remaining <= 0:
                raise LeaseRpcDenied("Lease expired after durable reservation")
            expiry = datetime.now(timezone.utc) + timedelta(seconds=min(30.0, remaining))
            grant_kwargs = {"reservation_key": key} if self.relay_journal is not None else {}
            grant = self.proxy.issue_grant(
                mission, lease_id=lease.lease_id, expires_at=expiry,
                max_requests=1, operation=(method, url), **grant_kwargs,
            )
            session.grants[key] = (grant, method, url, action)
            return {"grant": grant, "new": True}
        if operation == "artifact_put":
            if session.mode == "anonymous_bootstrap":
                raise LeaseRpcDenied("Anonymous bootstrap cannot upload raw artifacts")
            if set(payload) != {"body_b64"} or not isinstance(payload["body_b64"], str):
                raise LeaseRpcDenied("Bounded artifact bytes are required")
            raw = base64.b64decode(payload["body_b64"], validate=True)
            if len(raw) > 1024 * 1024:
                raise LeaseRpcDenied("Artifact exceeds one MiB")
            if session.account_context is not None:
                _validate_account_redaction(raw, session)
            digest = self.artifacts.put(raw)
            redacted = session.account_context is not None
            self.store.record_artifact(
                digest, len(raw), "application/json",
                str((self.artifacts.objects / digest).absolute()), redacted,
                producer_lease=lease,
            )
            session.uploaded[digest] = len(raw)
            return {"sha256": digest}
        if operation == "artifact_assert":
            if session.mode == "anonymous_bootstrap":
                raise LeaseRpcDenied("Anonymous bootstrap cannot assert raw artifacts")
            if set(payload) != {"sha256", "byte_count", "content_type", "redacted"}:
                raise LeaseRpcDenied("Artifact assertion fields disagree")
            digest = payload["sha256"]
            if (not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None
                    or payload["byte_count"] != session.uploaded.get(digest)
                    or payload["content_type"] != "application/json"
                    or payload["redacted"] is not (session.account_context is not None)):
                raise LeaseRpcDenied("Artifact was not produced by this lease")
            return {"accepted": True}
        if operation == "bootstrap_redacted_put":
            if (session.mode != "anonymous_bootstrap" or session.uploaded
                    or set(payload) != {"body_b64"}
                    or not isinstance(payload.get("body_b64"), str)):
                raise LeaseRpcDenied("One redacted anonymous artifact is required")
            try:
                raw = base64.b64decode(payload["body_b64"], validate=True)
                validate_redacted_bootstrap_artifact(raw, self.policy)
            except (ValueError, PolicyBlocked) as exc:
                raise LeaseRpcDenied("Anonymous artifact is not redacted metadata") from exc
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json",
                str((self.artifacts.objects / digest).absolute()), True,
                producer_lease=lease,
            )
            session.uploaded[digest] = len(raw)
            return {"sha256": digest}
        if operation == "artifact_get_parent":
            digest = payload.get("sha256")
            descriptor = session.descriptor
            if (set(payload) != {"sha256"} or session.mode != "observed_read"
                    or descriptor is None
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
            if session.mode == "anonymous_bootstrap":
                raise LeaseRpcDenied("Anonymous bootstrap has no raw workflow capture")
            if set(payload) != {"capture"} or not isinstance(payload["capture"], dict):
                raise LeaseRpcDenied("Workflow capture is malformed")
            record = dict(payload["capture"])
            record["observed_at"] = datetime.fromisoformat(record["observed_at"])
            mapped = MappedExchange(**record)
            if self.relay_journal is not None:
                try:
                    self.relay_journal.reconcile_capture(
                        ticket_id=mission.ticket_id, lease_id=lease.lease_id,
                        capture_id=mapped.capture_id,
                        capture_bytes=self.artifacts.get(mapped.evidence_hash),
                        grants=tuple(
                            GrantBinding(token, key, method, url)
                            for key, (token, method, url, _action) in session.grants.items()
                        ),
                    )
                except (RelayEvidenceMismatch, OSError, ValueError, KeyError) as exc:
                    raise LeaseRpcDenied("Workflow capture lacks matching relay bytes") from exc
            return {"accepted": self.store.record_workflow_capture(lease, mapped)}
        if operation == "negative_proof":
            if set(payload) != {"baseline_artifacts", "control_artifacts", "tested_artifacts"}:
                raise LeaseRpcDenied("Negative proof fields disagree")
            if session.mode != "observed_read":
                raise LeaseRpcDenied("Only observed-read worker can record a negative proof")
            if any(not isinstance(payload[name], list) or not payload[name]
                   for name in ("baseline_artifacts", "control_artifacts", "tested_artifacts")):
                raise LeaseRpcDenied("Negative proof requires typed artifact roles")
            self._assert_relay_evidence(session, tuple(
                ref for name in ("baseline_artifacts", "control_artifacts", "tested_artifacts")
                for ref in payload[name]
            ))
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
            self.end_headers()
            self.wfile.write(raw)

    return Handler


class LeaseRpcServer:
    def __init__(self, authority: LeaseRpcAuthority, *, host: str = "0.0.0.0",
                 port: int = 8082) -> None:
        if host not in {"0.0.0.0", "127.0.0.1"} or not 0 <= port <= 65535:
            raise ValueError("lease RPC bind address or port is invalid")
        self.server = ThreadingHTTPServer((host, port), _handler_type(authority))
        self.server.daemon_threads = True
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    @property
    def server_port(self) -> int:
        return self.server.server_port

    def __enter__(self) -> LeaseRpcServer:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
