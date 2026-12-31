"""Bounded authenticated HTML/JS route discovery with explicit admission.

This module captures an exact read through the brokered strict relay.  The
controller can then project route candidates from a completed, lease-bound
artifact and explicitly admit one exact GET.  HTML-advertised links and JS
string guesses are never presented as observed endpoint responses.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from enum import StrEnum
import hashlib
from html.parser import HTMLParser
import json
import re
from typing import Callable, Protocol
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from .artifacts import ArtifactStore
from .auth_discovery import (
    AuthPlan, DiscoveryBlocked, _authentication_failure_detail, _capture_auth,
    _discovery_failure_category,
    _rate_limit_detail, _safe_link,
)
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket, TicketStatus
from .coordination import Lease, WorkerResult, WorkerVerdict
from .decision_engine import WorkDecision
from .mapping import WorkflowMapper
from .planning_view import PlanningSnapshot
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .persona_sessions import SessionError
from .storage import StoredTicket
from .workflow_capture import WorkflowRecorder


_MAX_BODY = 128 * 1024
_MAX_RAW = 512 * 1024
_MAX_CANDIDATES = 32
_JS_LITERAL = re.compile(r"(?P<q>['\"`])(?P<route>/api/[A-Za-z0-9._~/-]{1,180})(?P=q)")


class RouteTier(StrEnum):
    HTML_ADVERTISED = "HTML_ADVERTISED"
    INFERRED_JS = "INFERRED_JS"


@dataclass(frozen=True, slots=True)
class RouteCandidate:
    exact_url: str
    tier: RouteTier
    source_ticket_id: str
    source_artifact_id: str
    source_url: str
    persona: str
    tenant: str


@dataclass(frozen=True, slots=True)
class ApprovedReadRoute:
    """Controller approval of one candidate in one accepted raw capture."""

    source_ticket_id: str
    source_artifact_id: str
    exact_url: str
    reason: str

    def __post_init__(self) -> None:
        if not self.source_ticket_id or not self.source_artifact_id or not self.exact_url:
            raise ValueError("approval needs source ticket, artifact, and exact URL")
        if not self.reason or len(self.reason) > 160 or any(ord(c) < 32 for c in self.reason):
            raise ValueError("controller reason must be 1–160 printable characters")


class HtmlDiscoveryStore(Protocol):
    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool: ...
    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool: ...
    def record_workflow_capture(self, lease: Lease, capture: object) -> bool: ...
    def planning_snapshot(self, ticket_ids: tuple[str, ...], *, after_event_id: int = 0,
                          limit: int = 100) -> PlanningSnapshot: ...
    def admit_evidence_derived_ticket(self, ticket: StoredTicket,
                                      source_evidence: dict[str, tuple[str, ...]],
                                      *, decision: WorkDecision | None = None) -> bool: ...


def html_seed(policy: EngagementPolicy, plan: AuthPlan, persona: str, exact_url: str) -> StoredTicket:
    """Create an operator-supplied, exact read seed; no URL is guessed here."""

    enforcer = PolicyEnforcer(policy)
    if persona not in plan.tenant_by_persona:
        raise ValueError("persona has no explicit authentication plan")
    target = _safe_link(plan.identity_url, exact_url, enforcer)
    if target != exact_url or target in {plan.login_url, plan.identity_url}:
        raise ValueError("seed must be an exact, query-free target URL")
    identifier = str(uuid5(NAMESPACE_URL, f"html-seed-v1:{policy.engagement_id}:{persona}:{target}"))
    return _read_ticket(policy, plan, persona, target, identifier, (),
                        "Capture an operator-supplied authenticated page or script")


def _read_ticket(policy: EngagementPolicy, plan: AuthPlan, persona: str, url: str,
                 ticket_id: str, prerequisites: tuple[str, ...], hypothesis: str) -> StoredTicket:
    enforcer = PolicyEnforcer(policy)
    for endpoint in (plan.login_url, plan.identity_url,
                     plan.form_recipe.preflight_url if plan.form_recipe else None):
        if endpoint is not None:
            enforcer.check_url(endpoint)
    preflight = plan.form_recipe.preflight_url if plan.form_recipe else None
    routes = [("POST", plan.login_url), ("GET", plan.identity_url), ("GET", url)]
    if preflight:
        routes.insert(0, ("GET", preflight))
    routes = list(dict.fromkeys(routes))
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=url, persona=persona,
        hypothesis=hypothesis, permitted_tools=("proxied_http",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("login", "identity", "exact GET response"),
        success_criterion="Authenticated response captured with lease provenance",
        stop_criterion="Stop on identity, scope, session, response, or budget disagreement",
        request_budget=8 if preflight else 6, request_allowlist=tuple(routes),
        prerequisites=prerequisites, resource_locks=(f"account:{persona}",),
        idempotency_key=ticket_id, ticket_id=ticket_id,
    )
    enforcer.check_ticket(mission)
    return StoredTicket.from_mission(
        mission, max_attempts=1 if plan.mode == "cookie_form" else 2,
        replay_safe=plan.mode != "cookie_form",
    )


class AuthenticatedResourceCaptureWorker:
    """Per-lease exact GET with fresh persona identity and no automatic fan-out."""

    def __init__(self, policy: EngagementPolicy, plan: AuthPlan, artifacts: ArtifactStore,
                 store: HtmlDiscoveryStore, *, executor_for_lease: Callable[[Lease], ExecutorFactory]):
        self.enforcer = PolicyEnforcer(policy)
        self.plan = plan
        self.artifacts = artifacts
        self.store = store
        self.executor_for_lease = executor_for_lease

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        try:
            self.enforcer.check_ticket(mission)
            if mission.persona not in self.plan.tenant_by_persona:
                raise DiscoveryBlocked("No explicit authentication plan for persona")
            if set(mission.permitted_tools) != {"proxied_http"} or mission.persistent_action:
                raise DiscoveryBlocked("Capture requires a read-only strict-relay ticket")
            if canonical_origin(mission.target_url) != canonical_origin(self.plan.login_url):
                raise DiscoveryBlocked("target and login origins disagree")
            if ("GET", mission.target_url) not in mission.request_allowlist:
                raise DiscoveryBlocked("exact target GET is absent from ticket")
            try:
                password = self.plan.password_for_persona(mission.persona)
            except Exception as exc:
                raise DiscoveryBlocked("credential callback unavailable") from exc
            if not isinstance(password, str) or not password:
                raise DiscoveryBlocked("credential is unavailable")
        except (ValueError, PolicyBlocked) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                detail=f"Authenticated capture blocked ({_discovery_failure_category(exc)})")

        counter = 0
        def reserve(_ticket: MissionTicket, method: str, url: str, action: str) -> None:
            nonlocal counter
            key = hashlib.sha256(
                f"{lease.lease_id}:{counter}:{method}:{url}:{action}".encode(),
            ).hexdigest()
            counter += 1
            self.store.reserve_requests(lease, 1, key)

        def register(digest: str, size: int) -> None:
            objects = getattr(self.artifacts, "objects", None)
            location = objects / digest if objects is not None else self.artifacts.root / digest
            self.store.record_artifact(digest, size, "application/json", str(location),
                                       False, producer_lease=lease)

        recorder = WorkflowRecorder(
            self.artifacts, WorkflowMapper(), register,
            lambda row: self.store.record_workflow_capture(lease, row),
        )
        adapter = BrokeredHttpAdapter(
            self.enforcer.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        session_id = "html-capture-" + lease.lease_id
        evidence: list[str] = []
        login = None
        tenant = self.plan.tenant_by_persona[mission.persona]

        def capture(action: str, exchange: object, current_session: str) -> None:
            mapped = recorder.record(exchange, persona_id=mission.persona,
                                     tenant_id=tenant, session_id=current_session,
                                     action_id=action, source="brokered_http")
            evidence.append(mapped.evidence_hash)

        try:
            options = dict(
                session_id=session_id, expected_tenant=tenant,
                password=password, login_url=self.plan.login_url,
                identity_url=self.plan.identity_url,
            )
            if self.plan.mode == "bearer_json":
                login = adapter.authenticate(
                    mission, **options, token_lifetime=self.plan.credential_lifetime,
                )
            elif self.plan.mode == "cookie_json":
                login = adapter.authenticate_cookie_json(
                    mission, **options, credential_lifetime=self.plan.credential_lifetime,
                    recipe=self.plan.cookie_recipe,
                )
            else:
                login = adapter.authenticate_cookie_form(
                    mission, **options, credential_lifetime=self.plan.credential_lifetime,
                    recipe=self.plan.form_recipe,
                )
            if login.preflight_exchange is not None:
                capture("form_preflight", login.preflight_exchange, session_id)
            capture("login", login.login_exchange, session_id)
            capture("identity_readback", login.identity_exchange, session_id)
            if mission.target_url == self.plan.identity_url:
                target = login.identity_exchange
            else:
                read = adapter.read_with_reacquisition(
                    login, mission, url=mission.target_url, plan=self.plan,
                )
                if read.reacquired:
                    if read.first_exchange is not None:
                        capture("capture_unauthorized", read.first_exchange, session_id)
                    assert read.refreshed_login is not None
                    renewed = read.refreshed_login
                    if renewed.preflight_exchange is not None:
                        capture("form_preflight_reacquired", renewed.preflight_exchange,
                                renewed.key.session_id)
                    capture("login_reacquired", renewed.login_exchange, renewed.key.session_id)
                    capture("identity_readback_reacquired", renewed.identity_exchange,
                            renewed.key.session_id)
                login = read.active_login
                target = read.exchange
                session_id = login.key.session_id
            capture("html_target", target, session_id)
            if target.status in {401, 403}:
                return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                    tuple(dict.fromkeys(evidence)),
                                    detail=f"Authenticated read blocked: HTTP {target.status}")
            if target.status == 429:
                return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                    tuple(dict.fromkeys(evidence)),
                                    detail=_rate_limit_detail(target))
            if target.status != 200:
                return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                    tuple(dict.fromkeys(evidence)),
                                    detail=f"Authenticated read HTTP {target.status}")
            return WorkerResult(mission.ticket_id, WorkerVerdict.OBSERVED,
                                tuple(dict.fromkeys(evidence)),
                                detail="Exact authenticated response captured; route parsing requires controller review")
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                capture("authentication_failed", exchange, session_id)
            rate_limited = next((row for row in exc.exchanges if row.status == 429), None)
            verdict = WorkerVerdict.INCOMPLETE if exc.transport_uncertain else WorkerVerdict.BLOCKED
            return WorkerResult(mission.ticket_id, verdict, tuple(dict.fromkeys(evidence)),
                                detail=(_rate_limit_detail(rate_limited)
                                        if rate_limited is not None else _authentication_failure_detail(exc)))
        except (DiscoveryBlocked, PolicyBlocked, SessionError) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                tuple(dict.fromkeys(evidence)),
                                detail=f"Authenticated capture blocked ({_discovery_failure_category(exc)})")
        finally:
            if login is not None:
                try:
                    adapter.close_session(login.key)
                except SessionError:
                    pass


class _Routes(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.base_hrefs: list[str] = []
        self.tags = 0
        self.truncated = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags += 1
        if self.tags > 2048:
            self.truncated = True
            return
        if tag == "base":
            value = next((value for name, value in attrs if name == "href"), None)
            if value is not None:
                self.base_hrefs.append(value)
            return
        if tag not in {"a", "script"}:
            return
        wanted = "href" if tag == "a" else "src"
        value = next((value for name, value in attrs if name == wanted), None)
        if value is not None:
            self.hrefs.append(value)


def _media_type(headers: object) -> str:
    if not isinstance(headers, list):
        raise DiscoveryBlocked("capture response headers are malformed")
    values = [pair[1].split(";", 1)[0].strip().lower() for pair in headers
              if isinstance(pair, list) and len(pair) == 2
              and all(isinstance(item, str) for item in pair)
              and pair[0].lower() == "content-type"]
    if len(values) != 1:
        raise DiscoveryBlocked("capture has no unique content type")
    return values[0]


def _raw_response(reader: Callable[[str], bytes], artifact_id: str) -> tuple[dict, bytes, str]:
    try:
        raw_bytes = reader(artifact_id)
        if len(raw_bytes) > _MAX_RAW:
            raise DiscoveryBlocked("raw capture exceeds parser limit")
        if hashlib.sha256(raw_bytes).hexdigest() != artifact_id:
            raise DiscoveryBlocked("raw capture digest disagrees with source artifact")
        raw = json.loads(raw_bytes)
        body = base64.b64decode(raw["response_body_b64"], validate=True)
        if len(body) > _MAX_BODY:
            raise DiscoveryBlocked("response body exceeds parser limit")
        if raw["method"] != "GET" or raw["status"] != 200:
            raise DiscoveryBlocked("capture is not a successful GET")
        media = _media_type(raw["response_headers"])
        if not isinstance(raw["url"], str):
            raise DiscoveryBlocked("capture URL is malformed")
        return raw, body, media
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise DiscoveryBlocked("accepted raw capture is unavailable or malformed") from exc


def route_candidates_from_capture(
    store: HtmlDiscoveryStore, artifact_reader: Callable[[str], bytes],
    policy: EngagementPolicy, plan: AuthPlan, source_ticket_id: str,
    source_artifact_id: str,
) -> tuple[RouteCandidate, ...]:
    """Parse one accepted target capture; never schedule parser output."""

    snapshot = store.planning_snapshot((source_ticket_id,), limit=200)
    if snapshot.engagement_id != policy.engagement_id or snapshot.captures_truncated:
        raise DiscoveryBlocked("source planning view is incomplete or from another engagement")
    ticket = snapshot.tickets[0]
    if (ticket.status is not TicketStatus.OBSERVED or ticket.result_evidence_truncated
            or source_artifact_id not in ticket.result_evidence_ids
            or ticket.persona not in plan.tenant_by_persona):
        raise DiscoveryBlocked("source artifact is not an accepted observed result")
    tenant = plan.tenant_by_persona[ticket.persona]
    accepted_captures = [row for row in snapshot.captures
                         if row.evidence_hash in ticket.result_evidence_ids]
    source = next((row for row in accepted_captures
                   if row.evidence_hash == source_artifact_id and row.action_id == "html_target"
                   and row.persona_id == ticket.persona and row.tenant_id == tenant
                   and row.method == "GET" and row.status_code == 200), None)
    identity = next((row for row in accepted_captures
                     if row.action_id in {"identity_readback", "identity_readback_reacquired"}
                     and row.persona_id == ticket.persona and row.tenant_id == tenant
                     and row.method == "GET" and row.status_code == 200), None)
    if source is None or identity is None:
        raise DiscoveryBlocked("accepted target lacks matching authenticated identity read-back")
    raw, body, media = _raw_response(artifact_reader, source_artifact_id)
    target_auth = _capture_auth(raw)
    if target_auth is None:
        raise DiscoveryBlocked("captured target lacks one brokered credential")
    matching_identity = False
    for row in accepted_captures:
        if (row.action_id not in {"identity_readback", "identity_readback_reacquired"}
                or row.persona_id != ticket.persona or row.tenant_id != tenant
                or row.method != "GET" or row.status_code != 200):
            continue
        try:
            identity_raw, _identity_body, _identity_media = _raw_response(
                artifact_reader, row.evidence_hash,
            )
        except DiscoveryBlocked:
            continue
        if identity_raw["url"] == plan.identity_url and _capture_auth(identity_raw) == target_auth:
            matching_identity = True
            break
    if not matching_identity:
        raise DiscoveryBlocked("target credential lacks a matching accepted identity capture")
    url = raw["url"]
    if (not url.startswith("http") or canonical_origin(url) != canonical_origin(plan.login_url)
            or _safe_link(plan.identity_url, url, PolicyEnforcer(policy)) != url):
        raise DiscoveryBlocked("captured target URL disagrees with scope")
    hrefs: list[str]
    tier: RouteTier
    resolution_base = url
    if media == "text/html":
        parser = _Routes()
        parser.feed(body.decode("utf-8", errors="replace"))
        parser.close()
        if parser.truncated:
            raise DiscoveryBlocked("HTML tag scan exceeded limit; refusing partial route projection")
        if len(parser.base_hrefs) > 1:
            raise DiscoveryBlocked("HTML has multiple base URLs; refusing ambiguous route projection")
        if parser.base_hrefs:
            resolution_base = _safe_link(url, parser.base_hrefs[0], PolicyEnforcer(policy))
        hrefs = parser.hrefs
        tier = RouteTier.HTML_ADVERTISED
    elif media in {"application/javascript", "text/javascript"}:
        hrefs = [match.group("route") for match in _JS_LITERAL.finditer(
            body.decode("utf-8", errors="replace"))]
        tier = RouteTier.INFERRED_JS
    else:
        return ()
    candidates: list[RouteCandidate] = []
    seen: set[str] = set()
    for href in hrefs:
        try:
            candidate_url = _safe_link(resolution_base, href, PolicyEnforcer(policy))
        except (DiscoveryBlocked, PolicyBlocked):
            continue
        if tier is RouteTier.INFERRED_JS and urlsplit(candidate_url).path != href:
            continue  # JS literal absolute paths must survive without normalization.
        if candidate_url in seen or candidate_url in {
            url, plan.login_url, plan.identity_url,
            plan.form_recipe.preflight_url if plan.form_recipe else None,
        }:
            continue
        seen.add(candidate_url)
        if len(candidates) >= _MAX_CANDIDATES:
            raise DiscoveryBlocked("route candidate cap reached; refusing partial projection")
        candidates.append(RouteCandidate(candidate_url, tier, source_ticket_id,
                                         source_artifact_id, url, ticket.persona, tenant))
    return tuple(candidates)


def admit_approved_read_route(
    store: HtmlDiscoveryStore, artifact_reader: Callable[[str], bytes],
    policy: EngagementPolicy, plan: AuthPlan, approval: ApprovedReadRoute,
    *, decision: WorkDecision | None = None,
) -> StoredTicket:
    """Re-derive one exact candidate, then commit a durable causal read ticket."""

    ticket, _selected = derived_read_ticket(
        store, artifact_reader, policy, plan, approval,
    )
    store.admit_evidence_derived_ticket(
        ticket, {approval.source_ticket_id: (approval.source_artifact_id,)},
        decision=decision,
    )
    return ticket


def derived_read_ticket(
    store: HtmlDiscoveryStore, artifact_reader: Callable[[str], bytes],
    policy: EngagementPolicy, plan: AuthPlan, approval: ApprovedReadRoute,
) -> tuple[StoredTicket, RouteCandidate]:
    """Rebuild an exact read without admission, for per-lease RPC attestation."""

    candidates = route_candidates_from_capture(
        store, artifact_reader, policy, plan,
        approval.source_ticket_id, approval.source_artifact_id,
    )
    selected = next((item for item in candidates if item.exact_url == approval.exact_url), None)
    if selected is None:
        raise DiscoveryBlocked("approved URL is absent from the accepted route projection")
    identifier = str(uuid5(NAMESPACE_URL,
                           f"html-route-v1:{policy.engagement_id}:{selected.persona}:"
                           f"{approval.source_ticket_id}:{approval.source_artifact_id}:"
                           f"{selected.exact_url}"))
    hypothesis = f"{selected.tier.value} route: {approval.reason}"
    ticket = _read_ticket(policy, plan, selected.persona, selected.exact_url,
                          identifier, (approval.source_ticket_id,), hypothesis)
    return ticket, selected
