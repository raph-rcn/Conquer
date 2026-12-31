"""Bounded, evidence-derived authenticated link discovery on local targets.

Only exact, query-free links from captured responses become read tickets. A
link is an inferred route until a separate ticket captures its response.
This module makes no vulnerability or coverage claim.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from datetime import timedelta
import hashlib
import json
from typing import Callable, Mapping, Protocol
from urllib.parse import unquote, urljoin, urlsplit
from uuid import uuid5, NAMESPACE_URL

from .artifacts import ArtifactStore
from .brokered_http import (
    BrokeredAuthenticationError, BrokeredHttpAdapter, CookieLoginRecipe,
    ExecutorFactory,
)
from .contracts import EngagementPolicy, MissionTicket, TicketStatus
from .coordination import Lease, WorkerResult, WorkerVerdict, safe_failure_category
from .form_login import FormLoginRecipe
from .http_executor import CapturedExchange
from .mapping import WorkflowMapper
from .planning_view import PlanningCapture, PlanningSnapshot
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .persona_sessions import SessionError
from .storage import StoredTicket
from .workflow_capture import WorkflowRecorder


class DiscoveryBlocked(ValueError):
    """An exact identity, link, evidence, session, or policy requirement failed."""


def _discovery_failure_category(exc: BaseException) -> str:
    return "DiscoveryBlocked" if isinstance(exc, DiscoveryBlocked) else safe_failure_category(exc)


@dataclass(frozen=True, slots=True)
class AuthPlan:
    """Operator supplied local login contract; passwords stay in a callback.

    The JSON Bearer parser recognizes username/password, access_token,
    token_type, user and tenant. JSON cookie login uses CookieLoginRecipe;
    explicit form cookie login uses FormLoginRecipe. These parsers do not
    claim SSO, MFA, OAuth refresh, or browser automation.
    """

    login_url: str
    identity_url: str
    tenant_by_persona: Mapping[str, str]
    password_for_persona: Callable[[str], str] = field(repr=False, compare=False)
    mode: str = "bearer_json"
    cookie_recipe: CookieLoginRecipe | None = None
    credential_lifetime: timedelta = timedelta(minutes=30)
    form_recipe: FormLoginRecipe | None = None

    def __post_init__(self) -> None:
        if self.mode not in {"bearer_json", "cookie_json", "cookie_form"}:
            raise ValueError("unsupported explicit login parser")
        if self.mode == "cookie_json" and not isinstance(self.cookie_recipe, CookieLoginRecipe):
            raise ValueError("cookie JSON login requires an explicit recipe")
        if self.mode == "bearer_json" and self.cookie_recipe is not None:
            raise ValueError("Bearer login cannot carry a cookie recipe")
        if self.mode == "cookie_form" and not isinstance(self.form_recipe, FormLoginRecipe):
            raise ValueError("cookie form login requires an explicit recipe")
        if self.mode != "cookie_form" and self.form_recipe is not None:
            raise ValueError("non-form login cannot carry a form recipe")
        if self.mode == "cookie_form" and self.cookie_recipe is not None:
            raise ValueError("form login cannot carry a JSON cookie recipe")
        if not self.tenant_by_persona or any(
            not isinstance(persona, str) or not persona or not isinstance(tenant, str) or not tenant
            for persona, tenant in self.tenant_by_persona.items()
        ):
            raise ValueError("explicit persona and tenant identities are required")
        if canonical_origin(self.login_url) != canonical_origin(self.identity_url):
            raise ValueError("login and identity origins disagree")
        if (self.form_recipe is not None and self.form_recipe.preflight_url is not None
                and canonical_origin(self.form_recipe.preflight_url)
                    != canonical_origin(self.login_url)):
            raise ValueError("form preflight and login origins disagree")
        if self.credential_lifetime <= timedelta(0):
            raise ValueError("credential lifetime must be positive")


@dataclass(frozen=True, slots=True)
class ObjectSchema:
    id_field: str = "id"
    owner_field: str = "owner"
    tenant_field: str = "tenant"
    candidate_href_field: str = "export_href"
    protected_value_field: str = "marker"
    protected_kind_field: str = "kind"
    protected_kind_value: str = "private_export"


@dataclass(frozen=True, slots=True)
class _BoundRead:
    capture: PlanningCapture
    raw: dict
    payload: dict | list
    identity_ref: str
    login_ref: str


@dataclass(frozen=True, slots=True)
class _BoundObject:
    read: _BoundRead
    object_id: str
    candidate_url: str


@dataclass(frozen=True, slots=True)
class _LinkScan:
    hrefs: tuple[str, ...]
    truncated: bool


@dataclass(frozen=True, slots=True)
class ObservedProtectedObject:
    """Privileged controller input assembled from accepted raw captures.

    URLs are exact query-free observed URLs. A controller must still check
    policy, provenance, admission and a fresh independent test before a
    finding. ``protected_value`` is never safe for an external model.
    """

    owner_persona: str
    owner_tenant: str
    attacker_persona: str
    attacker_tenant: str
    owner_object_id: str
    attacker_object_id: str
    owner_object_url: str
    attacker_object_url: str
    candidate_url: str
    attacker_candidate_url: str
    protected_value: str = field(repr=False)
    owner_identity_ref: str = ""
    owner_login_ref: str = ""
    owner_object_ref: str = ""
    candidate_source_ref: str = ""
    owner_candidate_ref: str = ""
    attacker_identity_ref: str = ""
    attacker_login_ref: str = ""
    attacker_object_ref: str = ""
    attacker_candidate_ref: str = ""
    source_ticket_ids: tuple[str, ...] = ()
    owner_response_sha256: str = ""
    attacker_response_sha256: str = ""
    candidate_response_sha256: str = ""
    attacker_candidate_response_sha256: str = ""
    candidate_href_relation: str = "export_href"
    protected_kind: str = "private_export"
    origin: str = ""
    method: str = "GET"
    path_template: str = ""
    evidence_tier: str = "OBSERVED"


class DiscoveryStore(Protocol):
    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool: ...
    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool: ...
    def record_workflow_capture(self, lease: Lease, capture: object) -> bool: ...
    def planning_snapshot(self, ticket_ids: tuple[str, ...], *, after_event_id: int = 0,
                          limit: int = 100) -> PlanningSnapshot: ...
    def ticket_ancestor_depth(self, ticket_id: str) -> int: ...


def _safe_link(base_url: str, href: str, policy: PolicyEnforcer) -> str:
    if not isinstance(href, str) or not href or len(href) > 2048:
        raise DiscoveryBlocked("link is missing or oversized")
    target = urljoin(base_url, href)
    parts = urlsplit(target)
    if (parts.username or parts.password or parts.query or parts.fragment
            or canonical_origin(target) != canonical_origin(base_url)
            or not parts.path.startswith("/")):
        raise DiscoveryBlocked("link is credential-bearing, signed, or crosses origin")
    segments = tuple(unquote(segment) for segment in parts.path.split("/"))
    if (any(len(segment) > 64 or "?" in segment or "#" in segment for segment in segments)
            or any(segment.lower() in {"signed", "signature", "access-token", "secret"}
                   for segment in segments)):
        raise DiscoveryBlocked("link path may contain a bearer value")
    policy.check_url(target)
    return target


def _json_body(body: bytes) -> dict | list:
    if len(body) > 1024 * 1024:
        raise DiscoveryBlocked("JSON response exceeds discovery limit")
    try:
        value = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiscoveryBlocked("response is not JSON") from exc
    if not isinstance(value, (dict, list)):
        raise DiscoveryBlocked("JSON response is not an object or list")
    return value


def _rate_limit_detail(exchange: CapturedExchange) -> str:
    retry_after = next((value for name, value in exchange.response_headers
                        if name.lower() == "retry-after"), "")
    bounded = (retry_after if retry_after.isascii() and retry_after.isdecimal()
               and len(retry_after) <= 5 else "unspecified")
    return f"Rate limited: HTTP 429; Retry-After {bounded}; no automatic retry"


def _authentication_failure_detail(exc: BrokeredAuthenticationError) -> str:
    """Describe a failed login without persisting broker or transport text."""

    if exc.transport_uncertain:
        return f"Authentication transport uncertain ({safe_failure_category(exc.__cause__ or exc)})"
    return "Authentication blocked (BrokeredAuthenticationError)"


def _scan_links(payload: dict | list, *, max_links: int) -> _LinkScan:
    """Scan a bounded response window before policy filters choose children.

    An object read-back has no list-level navigation href and exposes its
    export/preview hrefs as possible next steps. No URL is synthesized.
    """
    found: list[str] = []
    seen: set[str] = set()
    truncated = False
    visited = 0

    def add(href: str) -> None:
        nonlocal truncated
        if href in seen:
            return
        if len(found) >= max_links:
            truncated = True
            return
        seen.add(href)
        found.append(href)

    def visit(value: object, depth: int) -> None:
        nonlocal truncated, visited
        visited += 1
        if depth > 8 or visited > 2048 or len(found) >= max_links:
            truncated = True
            return
        if isinstance(value, list):
            if len(value) > 128:
                truncated = True
            for item in value[:128]:
                visit(item, depth + 1)
        elif isinstance(value, dict):
            href = value.get("href")
            if isinstance(href, str):
                add(href)
                return
            if "id" in value:
                for key in ("export_href", "preview_href"):
                    link = value.get(key)
                    if isinstance(link, str):
                        add(link)
                return
            if len(value) > 128:
                truncated = True
            for key, item in list(value.items())[:128]:
                if key == "links" and isinstance(item, dict):
                    if len(item) > 128:
                        truncated = True
                    for link in list(item.values())[:128]:
                        if isinstance(link, str):
                            add(link)
                else:
                    visit(item, depth + 1)

    if (isinstance(payload, dict) and "id" in payload and "owner" in payload
            and "tenant" in payload):
        for key in ("export_href", "preview_href"):
            link = payload.get(key)
            if isinstance(link, str):
                add(link)
    else:
        visit(payload, 0)
    return _LinkScan(tuple(found), truncated)


def _links(payload: dict | list, *, max_links: int) -> tuple[str, ...]:
    """Retain the bounded explicit-href projection for callers and tests."""

    return _scan_links(payload, max_links=max_links).hrefs


def _link_limitations(scan_truncated: bool, valid_links_omitted: int) -> str:
    parts = []
    if scan_truncated:
        parts.append("advertised-link scan was truncated, later routes unexamined")
    if valid_links_omitted:
        parts.append(
            f"{valid_links_omitted} scanned valid routes not scheduled by fan-out cap"
        )
    return "; " + "; ".join(parts) if parts else ""


class AuthenticatedLinkDiscoveryWorker:
    """A per-lease local worker with fresh persona login and durable captures.

    ``executor_for_lease`` must return a strict relay-backed factory in a real
    worker deployment. The worker never handles an unadmitted URL. Child
    admission is atomic with an accepted OBSERVED parent result.
    """

    def __init__(
        self, policy: EngagementPolicy, plan: AuthPlan, artifacts: ArtifactStore,
        store: DiscoveryStore, *, executor_for_lease: Callable[[Lease], ExecutorFactory],
        max_depth: int = 4, max_links_per_response: int = 8,
    ) -> None:
        self.policy = PolicyEnforcer(policy)
        self.plan = plan
        self.artifacts = artifacts
        self.store = store
        self.executor_for_lease = executor_for_lease
        if not 0 <= max_depth <= 16 or not 1 <= max_links_per_response <= 8:
            raise ValueError("discovery depth or fan-out cap is invalid")
        self.max_depth = max_depth
        self.max_links_per_response = max_links_per_response

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        if mission.persona not in self.plan.tenant_by_persona:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                detail="No explicit login plan for persona")
        try:
            self.policy.check_ticket(mission)
            if set(mission.permitted_tools) != {"proxied_http"}:
                raise DiscoveryBlocked("discovery requires the strict relay HTTP tool")
            depth = self.store.ticket_ancestor_depth(mission.ticket_id)
            if depth > self.max_depth:
                raise DiscoveryBlocked("discovery depth cap exceeded")
            if canonical_origin(mission.target_url) != canonical_origin(self.plan.identity_url):
                raise DiscoveryBlocked("target and login origins disagree")
            try:
                password = self.plan.password_for_persona(mission.persona)
            except Exception as exc:
                raise DiscoveryBlocked("credential callback unavailable") from exc
            if not isinstance(password, str) or not password:
                raise DiscoveryBlocked("credential is unavailable")
        except (ValueError, PolicyBlocked) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                detail=f"Discovery admission blocked ({_discovery_failure_category(exc)})")

        counter = [0]
        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            self.store.reserve_requests(lease, 1, hashlib.sha256(
                f"{lease.lease_id}:{method}:{url}:{action}:{counter[0]}".encode(),
            ).hexdigest())
            counter[0] += 1

        def register(digest: str, size: int) -> None:
            self.store.record_artifact(
                digest, size, "application/json", self._artifact_path(digest),
                False, producer_lease=lease,
            )
        recorder = WorkflowRecorder(
            self.artifacts, WorkflowMapper(), register,
            lambda row: self.store.record_workflow_capture(lease, row),
        )
        adapter = BrokeredHttpAdapter(
            self.policy.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        session_id = "discovery-" + lease.lease_id
        evidence: list[str] = []
        login = None
        try:
            if self.plan.mode == "bearer_json":
                login = adapter.authenticate(
                    mission, session_id=session_id,
                    expected_tenant=self.plan.tenant_by_persona[mission.persona],
                    password=password, login_url=self.plan.login_url,
                    identity_url=self.plan.identity_url,
                    token_lifetime=self.plan.credential_lifetime,
                )
            elif self.plan.mode == "cookie_json":
                login = adapter.authenticate_cookie_json(
                    mission, session_id=session_id,
                    expected_tenant=self.plan.tenant_by_persona[mission.persona],
                    password=password, login_url=self.plan.login_url,
                    identity_url=self.plan.identity_url,
                    credential_lifetime=self.plan.credential_lifetime,
                    recipe=self.plan.cookie_recipe,
                )
            else:
                login = adapter.authenticate_cookie_form(
                    mission, session_id=session_id,
                    expected_tenant=self.plan.tenant_by_persona[mission.persona],
                    password=password, login_url=self.plan.login_url,
                    identity_url=self.plan.identity_url,
                    credential_lifetime=self.plan.credential_lifetime,
                    recipe=self.plan.form_recipe,
                )
            initial = [("login", login.login_exchange),
                       ("identity_readback", login.identity_exchange)]
            if login.preflight_exchange is not None:
                initial.insert(0, ("form_preflight", login.preflight_exchange))
            for action, exchange in initial:
                mapped = recorder.record(
                    exchange, persona_id=mission.persona,
                    tenant_id=self.plan.tenant_by_persona[mission.persona],
                    session_id=session_id, action_id=action, source="brokered_http",
                )
                evidence.append(mapped.evidence_hash)
            if mission.target_url == self.plan.identity_url:
                target = login.identity_exchange
            else:
                read = adapter.read_with_reacquisition(
                    login, mission, url=mission.target_url, plan=self.plan,
                )
                if read.reacquired:
                    if read.first_exchange is not None:
                        mapped = recorder.record(
                            read.first_exchange, persona_id=mission.persona,
                            tenant_id=self.plan.tenant_by_persona[mission.persona],
                            session_id=session_id, action_id="discovery_unauthorized",
                            source="brokered_http",
                        )
                        evidence.append(mapped.evidence_hash)
                    assert read.refreshed_login is not None
                    renewed_exchanges = [
                        ("login_reacquired", read.refreshed_login.login_exchange),
                        ("identity_readback_reacquired", read.refreshed_login.identity_exchange),
                    ]
                    if read.refreshed_login.preflight_exchange is not None:
                        renewed_exchanges.insert(
                            0, ("form_preflight_reacquired", read.refreshed_login.preflight_exchange),
                        )
                    for action, exchange in renewed_exchanges:
                        mapped = recorder.record(
                            exchange, persona_id=mission.persona,
                            tenant_id=self.plan.tenant_by_persona[mission.persona],
                            session_id=read.refreshed_login.key.session_id,
                            action_id=action, source="brokered_http",
                        )
                        evidence.append(mapped.evidence_hash)
                login = read.active_login
                session_id = login.key.session_id
                target = read.exchange
            if target is not login.identity_exchange:
                mapped = recorder.record(
                    target, persona_id=mission.persona,
                    tenant_id=self.plan.tenant_by_persona[mission.persona],
                    session_id=session_id, action_id="discovery_target", source="brokered_http",
                )
                evidence.append(mapped.evidence_hash)
            if target.status in {401, 403}:
                return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                    tuple(evidence), detail=f"Authenticated read blocked: HTTP {target.status}")
            if target.status == 429:
                return WorkerResult(
                    mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence),
                    detail=_rate_limit_detail(target),
                )
            if target.status != 200:
                return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                    tuple(evidence), detail=f"Discovery read HTTP {target.status}")
            payload = _json_body(target.response_body)
            children: tuple[StoredTicket, ...] = ()
            scan_truncated = False
            valid_links_omitted = 0
            if depth < self.max_depth:
                children, scan_truncated, valid_links_omitted = self._children_from_payload(
                    mission, target.url, payload,
                )
            return WorkerResult(
                mission.ticket_id, WorkerVerdict.OBSERVED, tuple(dict.fromkeys(evidence)),
                detail=(f"Observed authenticated JSON; {len(children)} bounded links proposed"
                        + _link_limitations(scan_truncated, valid_links_omitted)),
                new_tickets=children,
            )
        except BrokeredAuthenticationError as exc:
            failed_session_id = session_id
            for exchange in exc.exchanges:
                if login is not None and exchange.url == self.plan.login_url:
                    failed_session_id = session_id + ":reacquire:1"
                mapped = recorder.record(
                    exchange, persona_id=mission.persona,
                    tenant_id=self.plan.tenant_by_persona[mission.persona],
                    session_id=failed_session_id, action_id="authentication_failed",
                    source="brokered_http",
                )
                evidence.append(mapped.evidence_hash)
            rate_limited = next((row for row in exc.exchanges if row.status == 429), None)
            verdict = (WorkerVerdict.INCOMPLETE if exc.transport_uncertain
                       else WorkerVerdict.BLOCKED)
            return WorkerResult(mission.ticket_id, verdict,
                                tuple(evidence), detail=(
                                    _rate_limit_detail(rate_limited)
                                    if rate_limited is not None else _authentication_failure_detail(exc)
                                ))
        except (DiscoveryBlocked, PolicyBlocked) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                tuple(evidence), detail=f"Discovery blocked ({_discovery_failure_category(exc)})")
        except SessionError as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                tuple(evidence),
                                detail=f"Authenticated session unavailable ({safe_failure_category(exc)})")
        finally:
            if login is not None:
                try:
                    adapter.close_session(login.key)
                except SessionError:
                    pass

    def _artifact_path(self, digest: str) -> str:
        objects = getattr(self.artifacts, "objects", None)
        if objects is not None:
            return str(objects / digest)
        return str(self.artifacts.root / digest)

    def _children_from_payload(
        self, parent: MissionTicket, source_url: str,
        payload: dict | list,
    ) -> tuple[tuple[StoredTicket, ...], bool, int]:
        """Select admitted exact URLs after scanning up to 64 advertised hrefs."""

        scan = _scan_links(payload, max_links=64)
        children: list[StoredTicket] = []
        selected: set[str] = set()
        omitted = 0
        for href in scan.hrefs:
            try:
                url = _safe_link(source_url, href, self.policy)
            except (DiscoveryBlocked, PolicyBlocked):
                continue
            if (url == source_url
                    or url in {self.plan.login_url, self.plan.identity_url,
                               self.plan.form_recipe.preflight_url if self.plan.form_recipe else None}
                    or url in selected):
                continue
            selected.add(url)
            if len(children) >= self.max_links_per_response:
                omitted += 1
                continue
            child = self._child(parent, url)
            children.append(StoredTicket.from_mission(
                child, max_attempts=1 if self.plan.mode == "cookie_form" else 2,
                replay_safe=self.plan.mode != "cookie_form",
            ))
        return tuple(children), scan.truncated, omitted

    def _child(self, parent: MissionTicket, url: str) -> MissionTicket:
        # Parent-specific IDs preserve the exact observed prerequisite. Two
        # parents may advertise the same URL; each read remains separately
        # provenance-bound rather than colliding during atomic result commit.
        ticket_id = str(uuid5(
            NAMESPACE_URL,
            f"{parent.engagement_id}:{parent.ticket_id}:{parent.persona}:GET:{url}",
        ))
        form = self.plan.mode == "cookie_form"
        preflight = self.plan.form_recipe.preflight_url if self.plan.form_recipe else None
        routes = [("POST", self.plan.login_url),
                  ("GET", self.plan.identity_url), ("GET", url)]
        if preflight:
            routes.insert(0, ("GET", preflight))
        return MissionTicket(
            engagement_id=parent.engagement_id, target_url=url, persona=parent.persona,
            hypothesis="Observe an authenticated link supplied by the preceding response",
            permitted_tools=parent.permitted_tools,
            permitted_actions=("authenticate", "read"),
            expected_evidence=("login", "identity", "exact GET response"),
            success_criterion="captured response and link provenance",
            stop_criterion="identity, policy, budget or response disagreement",
            request_budget=8 if form and preflight else 6,
            request_allowlist=tuple(routes),
            prerequisites=(parent.ticket_id,),
            resource_locks=(f"account:{parent.persona}",),
            priority=parent.priority,
            idempotency_key=ticket_id,
            ticket_id=ticket_id,
        )


def discovery_seed(policy: EngagementPolicy, plan: AuthPlan, persona: str) -> StoredTicket:
    if persona not in plan.tenant_by_persona:
        raise ValueError("persona has no explicit login plan")
    preflight = plan.form_recipe.preflight_url if plan.form_recipe else None
    routes = [("POST", plan.login_url), ("GET", plan.identity_url)]
    if preflight:
        routes.insert(0, ("GET", preflight))
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=plan.identity_url,
        persona=persona, hypothesis="Read authenticated identity and advertised root link",
        permitted_tools=("proxied_http",), permitted_actions=("authenticate", "read"),
        expected_evidence=("login", "identity"),
        success_criterion="identity read-back and bounded observed links",
        stop_criterion="login, identity, policy, or budget failure",
        request_budget=3 if preflight else 2,
        request_allowlist=tuple(routes),
        resource_locks=(f"account:{persona}",),
    )
    return StoredTicket.from_mission(
        mission, max_attempts=1 if plan.mode == "cookie_form" else 2,
        replay_safe=plan.mode != "cookie_form",
    )


def _raw_capture(reader: Callable[[str], bytes], ref: str) -> tuple[dict, dict | list]:
    try:
        raw = json.loads(reader(ref))
        body = base64.b64decode(raw["response_body_b64"], validate=True)
        payload = _json_body(body)
        if raw["method"] != "GET" or raw["status"] != 200:
            raise DiscoveryBlocked("accepted capture is not a successful GET")
        return raw, payload
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise DiscoveryBlocked("accepted capture artifact is unavailable or malformed") from exc


def _capture_auth(raw: dict) -> tuple[str, str] | None:
    """Return one captured credential type/value, rejecting mixed auth."""

    headers = raw.get("request_headers")
    if not isinstance(headers, list):
        return None
    found: list[tuple[str, str]] = []
    for pair in headers:
        if (not isinstance(pair, list) or len(pair) != 2
                or not all(isinstance(item, str) for item in pair)):
            return None
        name, value = pair
        if name.lower() in {"authorization", "cookie"}:
            found.append((name.lower(), value))
    if len(found) != 1 or not found[0][1]:
        return None
    if found[0][0] == "authorization" and not found[0][1].startswith("Bearer "):
        return None
    return found[0]


def derive_observed_objects(
    store: DiscoveryStore, artifact_reader: Callable[[str], bytes],
    ticket_ids: tuple[str, ...], *, owner_persona: str, owner_tenant: str,
    attacker_persona: str, attacker_tenant: str,
    schema: ObjectSchema = ObjectSchema(), policy: EngagementPolicy | None = None,
) -> tuple[ObservedProtectedObject, ...]:
    """Join only accepted, same-ticket identity/object/export raw captures.

    This is a privileged local projection; it never infers missing routes,
    treats a preview as protected, or uses target truth/state.
    """
    if not ticket_ids or len(ticket_ids) > 64 or len(set(ticket_ids)) != len(ticket_ids):
        raise ValueError("one to sixty-four distinct discovery tickets required")
    if policy is None:
        raise ValueError("an explicit engagement policy is required for route derivation")
    if owner_persona not in policy.allowed_personas or attacker_persona not in policy.allowed_personas:
        raise DiscoveryBlocked("descriptor persona is outside engagement scope")
    pages = tuple(store.planning_snapshot(ticket_ids[index:index + 16], limit=200)
                  for index in range(0, len(ticket_ids), 16))
    if (any(page.engagement_id != policy.engagement_id for page in pages)
            or len({(page.policy_version, page.policy_hash) for page in pages}) != 1):
        raise DiscoveryBlocked("planning pages disagree on engagement or policy")
    if any(page.captures_truncated for page in pages):
        raise DiscoveryBlocked("capture slice truncated; refusing incomplete join")
    tickets = tuple(item for page in pages for item in page.tickets)
    capture_rows = tuple(item for page in pages for item in page.captures)
    accepted = {item.ticket_id: item for item in tickets
                if item.status is TicketStatus.OBSERVED and not item.result_evidence_truncated}
    captures: dict[str, list[tuple[PlanningCapture, dict, dict | list]]] = {}
    for item in capture_rows:
        ticket = accepted.get(item.ticket_id)
        if ticket is None or item.evidence_hash not in ticket.result_evidence_ids:
            continue
        try:
            raw, payload = _raw_capture(artifact_reader, item.evidence_hash)
        except DiscoveryBlocked:
            continue  # An unreadable artifact never promotes a descriptor.
        if raw["method"] != item.method or raw["status"] != item.status_code:
            continue
        captures.setdefault(item.ticket_id, []).append((item, raw, payload))

    identified: list[_BoundRead] = []
    for ticket_id, rows in captures.items():
        ticket = accepted[ticket_id]
        sessions: dict[tuple[str, str], tuple[str, str] | None] = {}
        for identity_item, identity_raw, identity_payload in rows:
            if (identity_item.action_id not in {
                "identity_readback", "identity_readback_reacquired",
            } or not isinstance(identity_payload, dict)
                    or identity_payload.get("user") != ticket.persona
                    or identity_payload.get("tenant") != identity_item.tenant_id):
                continue
            suffix = ("_reacquired" if identity_item.action_id.endswith("_reacquired")
                      else "")
            login_ref = next((row.evidence_hash for row in capture_rows
                              if row.ticket_id == ticket_id
                              and row.action_id == "login" + suffix
                              and row.evidence_hash in ticket.result_evidence_ids), None)
            if login_ref is None:
                continue
            identity_auth = _capture_auth(identity_raw)
            if identity_auth is None:
                continue
            session = (identity_item.evidence_hash, login_ref)
            if identity_auth in sessions:
                sessions[identity_auth] = None  # Same credential is ambiguous.
            else:
                sessions[identity_auth] = session
        for item, raw, payload in rows:
            if item.action_id in {"identity_readback", "identity_readback_reacquired"}:
                continue
            auth = _capture_auth(raw)
            if auth is None:
                continue
            bound = sessions.get(auth)
            if bound is not None:
                identified.append(_BoundRead(item, raw, payload, bound[0], bound[1]))

    def gather(persona: str, tenant: str) -> list[_BoundObject]:
        result: list[_BoundObject] = []
        for read in identified:
            item, raw, payload = read.capture, read.raw, read.payload
            if (item.persona_id != persona or item.tenant_id != tenant
                    or not isinstance(payload, dict) or item.action_id != "discovery_target"):
                continue
            object_id = payload.get(schema.id_field)
            href = payload.get(schema.candidate_href_field)
            if (not isinstance(object_id, str) or not object_id
                    or payload.get(schema.owner_field) != persona
                    or payload.get(schema.tenant_field) != tenant
                    or not isinstance(href, str)):
                continue
            try:
                candidate = _safe_link(raw["url"], href, PolicyEnforcer(policy))
                parts = urlsplit(candidate)
                if parts.query or parts.fragment or parts.username or parts.password or canonical_origin(candidate) != canonical_origin(raw["url"]):
                    continue
                object_href = payload.get("href")
                if (not isinstance(object_href, str)
                        or _safe_link(raw["url"], object_href, PolicyEnforcer(policy)) != raw["url"]):
                    continue
            except (DiscoveryBlocked, PolicyBlocked, ValueError, KeyError):
                continue
            result.append(_BoundObject(read, object_id, candidate))
        return result

    owners, attackers = gather(owner_persona, owner_tenant), gather(attacker_persona, attacker_tenant)
    output: list[ObservedProtectedObject] = []
    for owner in owners:
        owner_item, owner_raw = owner.read.capture, owner.read.raw
        object_id, candidate = owner.object_id, owner.candidate_url
        owner_export = next((read for read in identified
                             if read.capture.persona_id == owner_persona
                             and read.capture.tenant_id == owner_tenant
                             and read.capture.action_id == "discovery_target"
                             and read.raw["url"] == candidate
                             and isinstance(read.payload, dict)
                             and read.payload.get(schema.id_field) == object_id
                             and read.payload.get(schema.owner_field) == owner_persona
                             and read.payload.get(schema.tenant_field) == owner_tenant
                             and read.payload.get(schema.protected_kind_field) == schema.protected_kind_value
                             and isinstance(read.payload.get(schema.protected_value_field), str)
                             and read.payload.get(schema.protected_value_field)), None)
        if owner_export is None:
            continue
        for attacker in attackers:
            attacker_item, attacker_raw = attacker.read.capture, attacker.read.raw
            attacker_id, attacker_candidate = attacker.object_id, attacker.candidate_url
            if attacker_id == object_id or attacker_candidate == candidate:
                continue
            attacker_export = next((read for read in identified
                                    if read.capture.persona_id == attacker_persona
                                    and read.capture.tenant_id == attacker_tenant
                                    and read.capture.action_id == "discovery_target"
                                    and read.raw["url"] == attacker_candidate
                                    and isinstance(read.payload, dict)
                                    and read.payload.get(schema.id_field) == attacker_id
                                    and read.payload.get(schema.owner_field) == attacker_persona
                                    and read.payload.get(schema.tenant_field) == attacker_tenant
                                    and read.payload.get(schema.protected_kind_field) == schema.protected_kind_value), None)
            if attacker_export is None:
                continue
            owner_body = base64.b64decode(owner_raw["response_body_b64"], validate=True)
            attacker_body = base64.b64decode(attacker_raw["response_body_b64"], validate=True)
            candidate_body = base64.b64decode(owner_export.raw["response_body_b64"], validate=True)
            attacker_candidate_body = base64.b64decode(
                attacker_export.raw["response_body_b64"], validate=True,
            )
            output.append(ObservedProtectedObject(
                owner_persona=owner_persona, owner_tenant=owner_tenant,
                attacker_persona=attacker_persona, attacker_tenant=attacker_tenant,
                owner_object_id=object_id, attacker_object_id=attacker_id,
                owner_object_url=owner_raw["url"], attacker_object_url=attacker_raw["url"],
                candidate_url=candidate, attacker_candidate_url=attacker_candidate,
                protected_value=owner_export.payload[schema.protected_value_field],
                owner_identity_ref=owner.read.identity_ref,
                owner_object_ref=owner_item.evidence_hash,
                owner_login_ref=owner.read.login_ref,
                candidate_source_ref=owner_item.evidence_hash,
                owner_candidate_ref=owner_export.capture.evidence_hash,
                attacker_identity_ref=attacker.read.identity_ref,
                attacker_login_ref=attacker.read.login_ref,
                attacker_object_ref=attacker_item.evidence_hash,
                attacker_candidate_ref=attacker_export.capture.evidence_hash,
                source_ticket_ids=tuple(dict.fromkeys((
                    owner_item.ticket_id, owner_export.capture.ticket_id,
                    attacker_item.ticket_id, attacker_export.capture.ticket_id,
                ))),
                owner_response_sha256=hashlib.sha256(owner_body).hexdigest(),
                attacker_response_sha256=hashlib.sha256(attacker_body).hexdigest(),
                candidate_response_sha256=hashlib.sha256(candidate_body).hexdigest(),
                attacker_candidate_response_sha256=hashlib.sha256(
                    attacker_candidate_body,
                ).hexdigest(),
                candidate_href_relation=schema.candidate_href_field,
                protected_kind=schema.protected_kind_value,
                origin=canonical_origin(candidate),
                path_template="/".join(
                    "{object_id}" if segment == object_id else segment
                    for segment in urlsplit(candidate).path.split("/")
                ),
            ))
    return tuple(output)
