"""HTTP(S) exchange capture through a running scope egress proxy.

This transport never opens a socket to a target origin. HTTPS also uses an
absolute-form request to the relay, rather than an opaque CONNECT tunnel. The
proxy is responsible for DNS pinning and TLS validation; process-level network
isolation must separately prevent a worker from creating its own sockets.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
from threading import RLock
from typing import Callable, Mapping
from urllib.parse import urljoin, urlsplit

from .contracts import MissionTicket
from .egress_proxy import ScopedEgressProxy
from .http_executor import (
    CapturedExchange, _bind_local_login, _check_bound_auth, _register_local_token,
)
from .policy import PolicyBlocked, PolicyEnforcer


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_GRANT_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_FORBIDDEN_HEADERS = frozenset({
    "host", "connection", "content-length", "transfer-encoding",
    "proxy-authorization", "proxy-connection", "expect", "upgrade", "te",
    "trailer", "forwarded", "x-forwarded-host", "x-forwarded-proto",
    "x-forwarded-port", "x-forwarded-prefix", "x-original-url",
    "x-rewrite-url", "x-http-method-override", "x-method-override",
    "x-original-method", "x-swarm-egress-grant",
})
_PROXY_REJECTIONS = frozenset({
    b"SCOPE_POLICY_BLOCKED", b"SCOPE_REDIRECT_BLOCKED",
    b"AMBIGUOUS_REDIRECT_BLOCKED", b"EGRESS_RATE_OR_BUDGET_LIMIT",
    b"METHOD_NOT_ALLOWED", b"REQUEST_TOO_LARGE", b"RESPONSE_TOO_LARGE",
    b"UPSTREAM_TIMEOUT", b"UPSTREAM_UNAVAILABLE",
    b"REQUEST_TARGET_TOO_LONG", b"MALFORMED_TARGET", b"DUPLICATE_HEADER",
    b"FOLDED_OR_MULTILINE_HEADER", b"ABSOLUTE_HTTP_URL_REQUIRED",
    b"USERINFO_FORBIDDEN", b"MALFORMED_PORT", b"ONE_HOST_REQUIRED",
    b"MALFORMED_HOST", b"HOST_TARGET_MISMATCH", b"AMBIGUOUS_HOP_HEADERS",
    b"AMBIGUOUS_CONNECTION", b"DUPLICATE_CONTENT_LENGTH",
    b"CONTENT_LENGTH_REQUIRED", b"INVALID_CONTENT_LENGTH",
    b"GET_BODY_NOT_ALLOWED", b"OPAQUE_CONNECT_DISABLED",
    b"GRANT_REQUIRED", b"INVALID_GRANT", b"GRANT_EXPIRED",
    b"GRANT_SCOPE_MISMATCH", b"GRANT_EXHAUSTED", b"GRANT_INACTIVE",
    b"REQUIRED_HEADER_MISSING",
    b"RELAY_JOURNAL_UNAVAILABLE", b"RELAY_JOURNAL_BINDING_MISSING",
    b"DUPLICATE_GRANT_HEADER", b"MALFORMED_GRANT_HEADER", b"EXPECT_NOT_SUPPORTED",
})


class ProxyTransportError(RuntimeError):
    """The relay could not obtain a trustworthy target response."""


class ProxyBlocked(PolicyBlocked):
    """The relay rejected a request or response under its scope controls."""


def _host_header(url: str) -> str:
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if hostname is None:
        raise PolicyBlocked("An absolute HTTP(S) URL is required")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    hostname = f"[{hostname}]" if ":" in hostname else hostname
    return hostname + (f":{port}" if port not in {80, 443} else "")


def _checked_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    supplied: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in (headers or {}).items():
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise PolicyBlocked("Invalid HTTP header name")
        if not isinstance(value, str) or any(
            ord(char) < 32 or ord(char) == 127 or ord(char) > 255 for char in value
        ):
            raise PolicyBlocked("Invalid HTTP header value")
        lower = name.lower()
        if lower in seen:
            raise PolicyBlocked("Duplicate case-insensitive HTTP header")
        if lower in _FORBIDDEN_HEADERS:
            raise PolicyBlocked("Low-level routing or framing header is forbidden")
        seen.add(lower)
        supplied[name] = value
    return supplied


class ProxiedHttpExecutor:
    """A ticket-aware, reservation-gated client for :class:`ScopedEgressProxy`.

    ``reserve_request`` has the same signature as ``HttpExecutor``'s callback.
    Every accepted attempt invokes it before opening a socket. Redirects are
    returned by the relay but rejected here; following one requires another
    exact ticket allowlist entry and a separate reservation.
    """

    def __init__(
        self,
        policy: PolicyEnforcer,
        proxy: ScopedEgressProxy,
        *,
        reserve_request: Callable[[MissionTicket, str, str, str], None],
        grant_for_ticket: Callable[[MissionTicket], str] | None = None,
        timeout: float = 10.0,
        max_response_bytes: int = 1024 * 1024,
        auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None] | None = None,
    ) -> None:
        if not isinstance(proxy, ScopedEgressProxy):
            raise TypeError("A running ScopedEgressProxy handle is required")
        parsed = urlsplit(proxy.url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.path not in {"", "/"}:
            raise ValueError("The relay must be bound to loopback HTTP")
        if not callable(reserve_request):
            raise ValueError("A durable request reservation callback is required")
        if timeout <= 0 or max_response_bytes < 1:
            raise ValueError("Invalid transport limits")
        self.policy = policy
        self.proxy = proxy
        self.reserve_request = reserve_request
        self.grant_for_ticket = grant_for_ticket
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.auth_guard = auth_guard
        self._capture_scoped_redirect = False
        self._proxy_host = parsed.hostname
        self._proxy_port = parsed.port
        self._requests = 0
        self._lock = RLock()

    def request(
        self,
        ticket: MissionTicket,
        *,
        method: str,
        url: str,
        action: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> CapturedExchange:
        if not {"http", "http_executor", "proxied_http"}.intersection(ticket.permitted_tools):
            raise PolicyBlocked("Proxy HTTP transport is not permitted by ticket")
        if not isinstance(body, bytes):
            raise TypeError("HTTP body must be bytes")
        if not isinstance(method, str) or not re.fullmatch(r"[A-Za-z]+", method):
            raise PolicyBlocked("Invalid HTTP method")
        method = method.upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise PolicyBlocked("HTTP method is unsupported by the relay")
        if not isinstance(url, str) or not url.isascii() or any(char in url for char in "\r\n\t #"):
            raise PolicyBlocked("Ambiguous HTTP request target")
        self.policy.check_ticket(ticket)
        self.policy.check_url(url)
        if action not in ticket.permitted_actions:
            raise PolicyBlocked("Action is not permitted by ticket")
        permitted = ticket.request_allowlist or (("GET", ticket.target_url),)
        if (method, url) not in permitted:
            raise PolicyBlocked("Request is not permitted by ticket")
        if (method not in {"GET", "HEAD", "OPTIONS"}
                and not self.policy.policy.allow_mutations
                and not self.policy.authentication_post_allowed(ticket, method, url, action)):
            raise PolicyBlocked("HTTP mutation is not authorized")
        if method in {"GET", "HEAD"} and body:
            raise PolicyBlocked("GET and HEAD requests cannot carry a body")
        request_headers = _checked_headers(self.policy.bind_required_headers(headers))
        if self.auth_guard is None:
            _check_bound_auth(ticket.engagement_id, ticket.persona, request_headers)
        else:
            self.auth_guard(ticket, request_headers, url)
        if self.auth_guard is None and method == "POST" and urlsplit(url).path == "/login":
            _bind_local_login(ticket.engagement_id, ticket.persona, body)
        request_headers["Host"] = _host_header(url)
        request_headers["Connection"] = "close"
        if method not in {"GET", "HEAD"} or body:
            request_headers["Content-Length"] = str(len(body))

        grant_token = None
        if self.grant_for_ticket is not None:
            grant_token = self.grant_for_ticket(ticket)
            if not isinstance(grant_token, str) or _GRANT_TOKEN.fullmatch(grant_token) is None:
                raise PolicyBlocked("Invalid egress grant token")
        elif getattr(self.proxy, "requires_grant", False):
            raise PolicyBlocked("Strict relay requires a ticket egress grant")

        with self._lock:
            if self._requests >= min(ticket.request_budget, self.policy.policy.max_requests):
                raise PolicyBlocked("Request budget exhausted")
            self.reserve_request(ticket, method, url, action)
            self._requests += 1

        connection = http.client.HTTPConnection(self._proxy_host, self._proxy_port, timeout=self.timeout)
        try:
            # Absolute-form is essential: origin-form would be a direct request
            # or be rejected by the relay. No CONNECT or redirect machinery is
            # involved, even when the target URL is HTTPS.
            connection.putrequest(method, url, skip_host=True, skip_accept_encoding=True)
            for name, value in request_headers.items():
                connection.putheader(name, value)
            if grant_token is not None:
                connection.putheader("X-Swarm-Egress-Grant", grant_token)
            connection.endheaders(body if body else None)
            response = connection.getresponse()
            response_headers = tuple(response.getheaders())
            if any(
                not _HEADER_NAME.fullmatch(name)
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                for name, value in response_headers
            ):
                raise ProxyTransportError("Ambiguous proxy response header")
            lengths = [value for name, value in response_headers if name.lower() == "content-length"]
            if len(lengths) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", lengths[0]):
                raise ProxyTransportError("Ambiguous proxy response length")
            if any(name.lower() == "transfer-encoding" for name, _ in response_headers):
                raise ProxyTransportError("Ambiguous proxy response framing")
            pins = [value for name, value in response_headers if name.lower() == "x-swarm-egress-pinned-ip"]
            if len(pins) > 1:
                raise ProxyTransportError("Ambiguous proxy destination pin")
            try:
                pinned_ip = str(ipaddress.ip_address(pins[0])) if pins else ""
            except ValueError as exc:
                raise ProxyTransportError("Invalid proxy destination pin") from exc
            length = int(lengths[0])
            if method != "HEAD" and length > self.max_response_bytes:
                raise ProxyTransportError("Proxy response exceeded capture limit")
            response_body = response.read(self.max_response_bytes + 1)
            if method != "HEAD" and len(response_body) != length:
                raise ProxyTransportError("Incomplete proxy response body")
            if len(response_body) > self.max_response_bytes:
                raise ProxyTransportError("Proxy response exceeded capture limit")
            if response_body in _PROXY_REJECTIONS:
                if response.status in {400, 403, 405, 413, 429}:
                    raise ProxyBlocked(response_body.decode("ascii"))
                raise ProxyTransportError(response_body.decode("ascii"))
            if response.status in range(300, 400):
                # The relay never follows a redirect and blocks off-scope
                # Locations. Only the canonical anonymous seed may retain the
                # bounded response metadata without a second request.
                from .anonymous_bootstrap import bootstrap_seed

                try:
                    canonical_bootstrap = bootstrap_seed(self.policy.policy).mission
                except (ValueError, PolicyBlocked):
                    canonical_bootstrap = None
                locations = [value for name, value in response_headers
                             if name.lower() == "location"]
                if (not self._capture_scoped_redirect or ticket != canonical_bootstrap
                        or len(locations) > 1):
                    raise ProxyBlocked("Redirect requires a separate admitted request")
                if locations:
                    self.policy.check_url(urljoin(url, locations[0]))
            captured = CapturedExchange(
                method=method,
                url=url,
                request_headers=tuple(request_headers.items()),
                request_body=body,
                status=response.status,
                response_headers=response_headers,
                response_body=response_body,
                pinned_ip=pinned_ip,
            )
            if (self.auth_guard is None and method == "POST"
                    and urlsplit(url).path == "/login" and captured.status == 200):
                _register_local_token(ticket.engagement_id, ticket.persona, response_body)
            return captured
        finally:
            connection.close()
