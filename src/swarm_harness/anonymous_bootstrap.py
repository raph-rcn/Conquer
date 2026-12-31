"""One reviewed, anonymous first-party GET with redacted route evidence.

This mode never logs in, follows a redirect, fetches a discovered route, or
stores a response body. Advertised routes are hints, not observed endpoints.
"""

from __future__ import annotations

import asyncio
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import re
from typing import Callable
from urllib.parse import urljoin, urlsplit
from uuid import NAMESPACE_URL, uuid5

from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .http_executor import CapturedExchange
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .proxied_http import ProxyBlocked, ProxyTransportError
from .storage import StoredTicket


_SAFE_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,180}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_BODY = 64 * 1024
_MAX_HINTS = 24
_AUTH_SEGMENTS = frozenset({
    "auth", "oauth", "login", "log-in", "signin", "sign-in", "signup",
    "sign-up", "register", "registration", "account", "accounts",
})
_ROUTE_SEGMENTS = _AUTH_SEGMENTS | frozenset({
    "api", "v1", "v2", "app", "user", "users", "session", "sessions",
    "create", "new", "start", "callback", "authorize", "en", "fr", "de",
})


def _unique_pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in rows:
        if key in result:
            raise ValueError("Duplicate anonymous artifact JSON key")
        result[key] = value
    return result


def _safe_auth_path(path: str) -> bool:
    if _SAFE_PATH.fullmatch(path) is None:
        return False
    segments = tuple(segment.lower() for segment in path.strip("/").split("/") if segment)
    return bool(segments and len(segments) <= 5
                and any(segment in _AUTH_SEGMENTS for segment in segments)
                and all(segment in _ROUTE_SEGMENTS for segment in segments))


def _safe_redirect_path(path: object, policy: EngagementPolicy) -> bool:
    if not isinstance(path, str) or _SAFE_PATH.fullmatch(path) is None:
        return False
    segments = tuple(segment.lower() for segment in path.strip("/").split("/") if segment)
    if len(segments) > 5 or any(segment not in _ROUTE_SEGMENTS for segment in segments):
        return False
    try:
        PolicyEnforcer(policy).check_url(policy.allowed_origins[0] + path)
    except PolicyBlocked:
        return False
    return True


def bootstrap_seed(policy: EngagementPolicy) -> StoredTicket:
    if (len(policy.allowed_origins) != 1 or policy.allowed_personas != ("anonymous",)
            or policy.allowed_actions != ("read",) or policy.allowed_methods != ("GET",)
            or policy.allow_mutations or policy.max_requests != 1
            or policy.max_concurrency != 1 or policy.max_tickets != 1
            or policy.max_model_cost_usd != 0
            or policy.max_requests_per_second is None
            or not 0 < policy.max_requests_per_second <= 0.5
            or policy.max_request_burst != 1
            or len(policy.required_request_headers) != 1
            or policy.required_request_headers[0][0].lower() != "x-bug-bounty"
            or not 1 <= len(policy.allowed_ip_networks) <= 8):
        raise ValueError("Anonymous bootstrap needs one exact read-only policy")
    for network in policy.allowed_ip_networks:
        parsed_network = ipaddress.ip_network(network, strict=True)
        if parsed_network.prefixlen != parsed_network.max_prefixlen:
            raise ValueError("Anonymous bootstrap needs exact IP pins")
    origin = policy.allowed_origins[0]
    url = origin + "/"
    identifier = str(uuid5(NAMESPACE_URL, f"anonymous-bootstrap-v1:{policy.engagement_id}:{url}"))
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=url, persona="anonymous",
        hypothesis="Capture the first-party public entry response and advertised authentication routes",
        permitted_tools=("proxied_http",), permitted_actions=("read",),
        expected_evidence=("redacted response metadata", "advertised route hints"),
        success_criterion="One exact GET is captured with a lease-bound redacted artifact",
        stop_criterion="Stop after one response, policy denial, or transport failure",
        request_budget=1, request_allowlist=(("GET", url),),
        resource_locks=(f"origin:{origin}",),
        idempotency_key=identifier, ticket_id=identifier,
    )
    PolicyEnforcer(policy).check_ticket(mission, now=policy.starts_at)
    return StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False)


def require_bootstrap_ticket(policy: EngagementPolicy, ticket: StoredTicket) -> None:
    if type(ticket) is not StoredTicket or ticket != bootstrap_seed(policy):
        raise PolicyBlocked("Anonymous bootstrap ticket differs from the one admitted seed")


class _AdvertisedRoutes(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.routes: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "a":
            value, method = attributes.get("href"), "GET"
        elif tag == "form":
            value, method = attributes.get("action"), str(attributes.get("method") or "GET").upper()
        else:
            return
        if isinstance(value, str) and method in {"GET", "POST"}:
            self.routes.append((tag, method, value))


def _route_hints(exchange: CapturedExchange, policy: EngagementPolicy) -> list[dict[str, str]]:
    if 300 <= exchange.status < 400:
        return []
    headers = {name.lower(): value for name, value in exchange.response_headers}
    if (not headers.get("content-type", "").lower().startswith("text/html")
            or len(exchange.response_body) > _MAX_BODY):
        return []
    parser = _AdvertisedRoutes()
    parser.feed(exchange.response_body.decode("utf-8", errors="replace"))
    result: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for tag, method, raw in parser.routes:
        if len(result) >= _MAX_HINTS:
            break
        try:
            exact = urljoin(exchange.url, raw)
            parsed = urlsplit(exact)
            if (parsed.scheme != "https" and parsed.hostname != "127.0.0.1"
                    or parsed.query or parsed.fragment or parsed.username or parsed.password
                    or canonical_origin(exact) != policy.allowed_origins[0]
                    or not _safe_auth_path(parsed.path or "/")):
                continue
            PolicyEnforcer(policy).check_url(exact)
        except (ValueError, PolicyBlocked):
            continue
        item = (parsed.path or "/", method)
        if item not in seen:
            seen.add(item)
            result.append({"path": item[0], "method": method, "source": tag,
                           "tier": "HTML_ADVERTISED"})
    return result


def _redirect_hint(exchange: CapturedExchange, policy: EngagementPolicy) -> tuple[str, str | None]:
    if not 300 <= exchange.status < 400:
        return "not_redirect", None
    locations = [value for name, value in exchange.response_headers
                 if name.lower() == "location"]
    if not locations:
        return "missing", None
    if len(locations) != 1:
        raise ValueError("Anonymous redirect has ambiguous Location headers")
    if not locations[0].strip():
        return "missing", None
    try:
        exact = urljoin(exchange.url, locations[0])
        parsed = urlsplit(exact)
        if canonical_origin(exact) != policy.allowed_origins[0]:
            raise ValueError("Anonymous redirect leaves the exact origin")
        PolicyEnforcer(policy).check_url(exact)
    except PolicyBlocked as exc:
        raise ValueError("Anonymous redirect leaves the exact scope") from exc
    path = parsed.path or "/"
    if parsed.query or parsed.fragment or not _safe_redirect_path(path, policy):
        return "redacted", None
    return "safe_path", path


def redacted_bootstrap_artifact(exchange: CapturedExchange, policy: EngagementPolicy) -> bytes:
    """Store metadata and same-origin route hints; omit all request/response body bytes."""

    if (exchange.method != "GET" or exchange.request_body
            or exchange.url != bootstrap_seed(policy).mission.target_url):
        raise ValueError("Anonymous capture differs from the exact first-origin GET")
    redirect_state, redirect_path = _redirect_hint(exchange, policy)
    headers = {name.lower(): value for name, value in exchange.response_headers}
    content_type = headers.get("content-type", "").split(";", 1)[0].lower()[:64]
    if not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+|", content_type):
        content_type = ""
    row = {
        "schema": "anonymous-bootstrap-redacted-v2",
        "method": "GET", "url": exchange.url,
        "pinned_ip": exchange.pinned_ip,
        "status": exchange.status, "content_type": content_type,
        "body_sha256": hashlib.sha256(exchange.response_body).hexdigest(),
        "body_bytes": len(exchange.response_body),
        "body_omitted": True,
        "redirect_location_state": redirect_state,
        "redirect_path_hint": redirect_path,
        "route_hints": _route_hints(exchange, policy),
    }
    raw = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
    validate_redacted_bootstrap_artifact(raw, policy)
    return raw


def validate_redacted_bootstrap_artifact(raw: bytes, policy: EngagementPolicy) -> dict:
    """Controller-side shape gate before encrypting an anonymous worker upload."""

    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ValueError("Anonymous bootstrap artifact exceeds redacted metadata limit")
    try:
        row = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Anonymous bootstrap artifact is not JSON") from exc
    if (not isinstance(row, dict) or set(row) != {
            "schema", "method", "url", "pinned_ip", "status", "content_type", "body_sha256",
            "body_bytes", "body_omitted", "redirect_location_state",
            "redirect_path_hint", "route_hints",
        } or row["schema"] != "anonymous-bootstrap-redacted-v2"
            or row["method"] != "GET" or row["url"] != bootstrap_seed(policy).mission.target_url
            or row["pinned_ip"] not in tuple(
                network.split("/", 1)[0] for network in policy.allowed_ip_networks
            )
            or type(row["status"]) is not int or not 100 <= row["status"] <= 599
            or not isinstance(row["content_type"], str)
            or len(row["content_type"]) > 64
            or re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+|", row["content_type"]) is None
            or not isinstance(row["body_sha256"], str)
            or _DIGEST.fullmatch(row["body_sha256"]) is None
            or type(row["body_bytes"]) is not int or not 0 <= row["body_bytes"] <= 1024 * 1024
            or row["body_omitted"] is not True
            or not isinstance(row["redirect_location_state"], str)
            or row["redirect_location_state"] not in {
                "not_redirect", "missing", "redacted", "safe_path",
            }
            or ((300 <= row["status"] < 400)
                != (row["redirect_location_state"] != "not_redirect"))
            or (row["redirect_location_state"] == "safe_path"
                and not _safe_redirect_path(row["redirect_path_hint"], policy))
            or (row["redirect_location_state"] != "safe_path"
                and row["redirect_path_hint"] is not None)
            or not isinstance(row["route_hints"], list)
            or len(row["route_hints"]) > _MAX_HINTS
            or (300 <= row["status"] < 400 and row["route_hints"])):
        raise ValueError("Anonymous bootstrap artifact contains unapproved fields")
    for hint in row["route_hints"]:
        if (not isinstance(hint, dict)
                or set(hint) != {"path", "method", "source", "tier"}
                or not isinstance(hint["path"], str)
                or not _safe_auth_path(hint["path"])
                or hint["method"] not in {"GET", "POST"}
                or hint["source"] not in {"a", "form"}
                or hint["tier"] != "HTML_ADVERTISED"):
            raise ValueError("Anonymous bootstrap route hint is not redacted and bounded")
    return row


class AnonymousBootstrapWorker:
    def __init__(self, policy: EngagementPolicy,
                 executor_for_lease: Callable[[Lease], object],
                 put_redacted: Callable[[bytes], str]) -> None:
        self.policy = policy
        self.executor_for_lease = executor_for_lease
        self.put_redacted = put_redacted

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        require_bootstrap_ticket(self.policy, lease.ticket)
        mission = lease.ticket.mission
        try:
            exchange = self.executor_for_lease(lease).request(
                mission, method="GET", url=mission.target_url, action="read", headers={},
            )
        except ProxyBlocked as exc:
            # A redirect or relay policy denial is an observed operational
            # block, not a malformed worker context. The relay never follows
            # the Location, and the one-attempt ticket is not retried.
            reason = str(exc)
            if reason not in {
                "Redirect requires a separate admitted request",
                "SCOPE_REDIRECT_BLOCKED", "AMBIGUOUS_REDIRECT_BLOCKED",
                "SCOPE_POLICY_BLOCKED", "REQUIRED_HEADER_MISSING",
                "EGRESS_RATE_OR_BUDGET_LIMIT", "GRANT_INACTIVE",
            }:
                reason = "relay policy denial"
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED, (),
                                detail="Anonymous bootstrap blocked: " + reason)
        except (ProxyTransportError, OSError, TimeoutError):
            return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE, (),
                                detail="Anonymous bootstrap transport outcome is unavailable")
        digest = self.put_redacted(redacted_bootstrap_artifact(exchange, self.policy))
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise ValueError("Controller did not accept redacted bootstrap evidence")
        if exchange.status == 429:
            verdict, detail = WorkerVerdict.BLOCKED, "First-party bootstrap rate limited"
        elif exchange.status >= 500:
            verdict, detail = WorkerVerdict.INCOMPLETE, "First-party bootstrap received a server error"
        elif exchange.status in {401, 403}:
            verdict, detail = WorkerVerdict.BLOCKED, "Public entry requires authentication"
        elif 300 <= exchange.status < 400:
            verdict = WorkerVerdict.OBSERVED
            detail = "First-party redirect metadata captured; destination was not fetched"
        else:
            verdict = WorkerVerdict.OBSERVED
            detail = "One first-party response captured; route hints are untested"
        return WorkerResult(mission.ticket_id, verdict, (digest,), detail=detail)
