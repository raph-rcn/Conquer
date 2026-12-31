"""Scope-enforcing HTTP application relay for isolated worker egress.

Clients send absolute-form HTTP requests (including ``https://`` URLs) to this
loopback proxy.  The proxy resolves and pins the destination, verifies TLS for
HTTPS, and inspects redirects before returning them.  Opaque CONNECT tunnels
are rejected because they would hide paths, response redirects, and framing
from policy checks.  Network isolation must force workers to use this relay;
this module cannot prevent a process with unrestricted sockets from bypassing
it.  The relay intentionally does not implement WebSocket or raw HTTP/2.
"""

from __future__ import annotations

import http.client
from datetime import datetime, timezone
import hashlib
import ipaddress
import math
import re
import secrets
import socket
import ssl
import time
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Event, Lock, Thread
from typing import Callable, Iterator
from urllib.parse import unquote, urljoin, urlsplit

from .contracts import EngagementPolicy, MissionTicket
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .relay_digest_journal import RECEIPT_HEADER, RelayDigestJournal


_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}
GRANT_HEADER = "X-Swarm-Egress-Grant"
_GRANT_HEADER_LOWER = GRANT_HEADER.lower()
_GRANT_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}\Z")
PINNED_IP_HEADER = "X-Swarm-Egress-Pinned-IP"
_PINNED_IP_HEADER_LOWER = PINNED_IP_HEADER.lower()
_RECEIPT_HEADER_LOWER = RECEIPT_HEADER.lower()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, hostname: str, port: int, pinned_ip: str, timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(hostname, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclass(frozen=True, slots=True)
class EgressLimits:
    allowed_methods: tuple[str, ...] = ("GET", "HEAD")
    max_request_bytes: int = 64 * 1024
    max_response_bytes: int = 1024 * 1024
    max_requests: int = 100
    timeout_seconds: float = 10.0
    dns_timeout_seconds: float = 3.0
    requests_per_second: float = 10.0
    burst: int = 10
    wait_for_rate_slot: bool = False
    max_rate_wait_seconds: float = 0.0

    def __post_init__(self) -> None:
        if not self.allowed_methods or any(method != method.upper() for method in self.allowed_methods):
            raise ValueError("allowed methods must be explicit uppercase HTTP verbs")
        if (
            self.max_request_bytes < 0 or self.max_response_bytes < 1
            or self.max_requests < 1 or self.timeout_seconds <= 0
            or self.dns_timeout_seconds <= 0
            or not isinstance(self.requests_per_second, (int, float))
            or isinstance(self.requests_per_second, bool)
            or not math.isfinite(self.requests_per_second)
            or self.requests_per_second <= 0
            or not isinstance(self.burst, int) or isinstance(self.burst, bool)
            or self.burst < 1
            or not isinstance(self.wait_for_rate_slot, bool)
            or (self.wait_for_rate_slot and not 0 < self.max_rate_wait_seconds <= 15)
            or (not self.wait_for_rate_slot and self.max_rate_wait_seconds != 0)
        ):
            raise ValueError("invalid egress limits")


@dataclass(frozen=True, slots=True)
class EgressDecision:
    method: str
    origin: str
    path: str
    status: int
    reason: str
    pinned_ip: str = ""


@dataclass(slots=True)
class _Grant:
    ticket_id: str
    lease_id: str | None
    allowlist: frozenset[tuple[str, str]]
    expires_at: datetime
    monotonic_deadline: float
    remaining: int
    reservation_key: str | None = None


class _State:
    def __init__(
        self, policy: EngagementPolicy, limits: EgressLimits,
        tls_context: ssl.SSLContext | None,
        strict_grants: bool = False,
        ticket_admission: Callable[[MissionTicket], bool] | None = None,
        grant_active: Callable[[str], bool | str] | None = None,
        journal: RelayDigestJournal | None = None,
    ) -> None:
        if strict_grants and not callable(ticket_admission):
            raise ValueError("Strict egress grants require a trusted ticket admission callback")
        if journal is not None and (not strict_grants or not isinstance(journal, RelayDigestJournal)):
            raise ValueError("Relay digest journal requires strict grants")
        if grant_active is not None and not callable(grant_active):
            raise ValueError("grant_active must be callable")
        if policy.max_requests_per_second is not None and (
            limits.requests_per_second > policy.max_requests_per_second
            or limits.burst > policy.max_request_burst
        ):
            raise ValueError("Relay request rate or burst exceeds the engagement policy")
        self.policy = PolicyEnforcer(policy)
        self.limits = limits
        self.tls_context = tls_context or ssl.create_default_context()
        self.strict_grants = strict_grants
        self.ticket_admission = ticket_admission
        self.grant_active = grant_active
        self.journal = journal
        self.networks = tuple(ipaddress.ip_network(value, strict=False) for value in policy.allowed_ip_networks)
        self.lock = Lock()
        self.requests = 0
        self.tokens = float(limits.burst)
        self.last_refill = time.monotonic()
        self.decisions: list[EgressDecision] = []
        self.dns_slots = BoundedSemaphore(4)
        self.grants: dict[str, _Grant] = {}
        self.ticket_contracts: dict[str, MissionTicket] = {}
        self.ticket_spent: dict[str, int] = {}

    def issue_grant(
        self, ticket: MissionTicket, *, expires_at: datetime, max_requests: int | None = None,
        lease_id: str | None = None, operation: tuple[str, str] | None = None,
        reservation_key: str | None = None,
    ) -> str:
        """Mint a one-ticket capability after trusted admission confirmation."""

        if not self.strict_grants:
            raise ValueError("Egress grants are available only in strict mode")
        self.policy.check_ticket(ticket)
        if self.ticket_admission is None or not self.ticket_admission(ticket):
            raise PolicyBlocked("Ticket is not admitted for an egress grant")
        if lease_id is not None and (not isinstance(lease_id, str) or not lease_id):
            raise ValueError("lease_id must be a nonempty string")
        if lease_id is not None and self.grant_active is None:
            raise ValueError("Lease-bound grants require a grant_active callback")
        if not self._active_for(ticket.ticket_id, lease_id):
            raise PolicyBlocked("Ticket lease is not active for an egress grant")
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise ValueError("Grant expiry must be timezone aware")
        now = datetime.now(timezone.utc)
        if expires_at <= now or (self.policy.policy.ends_at and expires_at > self.policy.policy.ends_at):
            raise ValueError("Grant expiry must fit the active engagement window")
        budget = ticket.request_budget if max_requests is None else max_requests
        if not isinstance(budget, int) or isinstance(budget, bool) or budget < 1 or budget > ticket.request_budget:
            raise ValueError("Grant budget must be positive and no larger than the ticket budget")
        if self.journal is not None and (
            lease_id is None or operation is None or budget != 1
            or not isinstance(reservation_key, str) or not reservation_key
        ):
            raise ValueError("Journaled grants require a lease and exact one-use reservation")
        allowlist = frozenset(ticket.request_allowlist or (("GET", ticket.target_url),))
        if operation is not None:
            if (not isinstance(operation, tuple) or len(operation) != 2
                    or not all(isinstance(part, str) for part in operation)
                    or operation not in allowlist or budget != 1):
                raise PolicyBlocked("Single-request grant must match one canonical ticket operation")
            allowlist = frozenset((operation,))
        for method, url in allowlist:
            if method not in self.limits.allowed_methods:
                raise PolicyBlocked("Ticket method is not allowed by the proxy")
            if method not in self.policy.policy.allowed_methods:
                raise PolicyBlocked("Ticket method is outside engagement scope")
            self.policy.check_url(url)
            if (method not in {"GET", "HEAD", "OPTIONS"}
                    and not self.policy.policy.allow_mutations
                    and not self.policy.authentication_post_allowed(
                        ticket, method, url, "authenticate")):
                raise PolicyBlocked("Ticket mutation is outside policy")
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        grant = _Grant(ticket.ticket_id, lease_id, allowlist, expires_at,
                       time.monotonic() + (expires_at - now).total_seconds(), budget,
                       reservation_key)
        with self.lock:
            prior = self.ticket_contracts.get(ticket.ticket_id)
            if prior is not None and prior != ticket:
                raise PolicyBlocked("Ticket ID cannot be reused with a different grant contract")
            if self.ticket_spent.get(ticket.ticket_id, 0) >= ticket.request_budget:
                raise PolicyBlocked("Ticket egress budget is exhausted")
            self.ticket_contracts[ticket.ticket_id] = ticket
            self.grants[digest] = grant
        return token

    def revoke_grant(self, token: str) -> bool:
        if not isinstance(token, str):
            raise ValueError("Grant token must be a string")
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            return self.grants.pop(digest, None) is not None

    def _grant_denial_locked(self, token: str | None, method: str, url: str) -> str | None:
        if not self.strict_grants:
            return None
        if token is None:
            return "GRANT_REQUIRED"
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        grant = self.grants.get(digest)
        if grant is None:
            return "INVALID_GRANT"
        if datetime.now(timezone.utc) >= grant.expires_at or time.monotonic() >= grant.monotonic_deadline:
            return "GRANT_EXPIRED"
        if (method, url) not in grant.allowlist:
            return "GRANT_SCOPE_MISMATCH"
        contract = self.ticket_contracts[grant.ticket_id]
        if grant.remaining < 1 or self.ticket_spent.get(grant.ticket_id, 0) >= contract.request_budget:
            return "GRANT_EXHAUSTED"
        return None

    def _active_for(self, ticket_id: str, lease_id: str | None) -> bool:
        if self.grant_active is None:
            return True
        try:
            active = self.grant_active(ticket_id)
        except Exception:
            return False
        return active == lease_id if lease_id is not None else active is True

    def grant_denial(self, token: str | None, method: str, url: str) -> str | None:
        with self.lock:
            denial = self._grant_denial_locked(token, method, url)
            if denial is not None or not self.strict_grants or self.grant_active is None:
                return denial
            assert token is not None
            grant = self.grants[hashlib.sha256(token.encode("ascii")).hexdigest()]
            ticket_id, lease_id = grant.ticket_id, grant.lease_id
        if not self._active_for(ticket_id, lease_id):
            return "GRANT_INACTIVE"
        with self.lock:
            return self._grant_denial_locked(token, method, url)

    def authentication_grant_allowed(self, token: str | None, method: str, url: str) -> bool:
        """The relay accepts a read-only login POST only under an exact ticket grant."""

        if not self.strict_grants or token is None:
            return False
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self.lock:
            grant = self.grants.get(digest)
            if grant is None or (method, url) not in grant.allowlist:
                return False
            ticket = self.ticket_contracts.get(grant.ticket_id)
            return ticket is not None and self.policy.authentication_post_allowed(
                ticket, method, url, "authenticate",
            )

    def reserve_for_request(self, token: str | None, method: str, url: str) -> str | None:
        """Atomically charge the global rate/cap and this exact grant."""

        started = time.monotonic()
        while True:
            denial = self.grant_denial(token, method, url)
            if denial is not None:
                return denial
            with self.lock:
                denial = self._grant_denial_locked(token, method, url)
                if denial is not None:
                    return denial
                now = time.monotonic()
                self.tokens = min(
                    float(self.limits.burst),
                    self.tokens + (now - self.last_refill) * self.limits.requests_per_second,
                )
                self.last_refill = now
                if self.requests >= min(self.limits.max_requests, self.policy.policy.max_requests):
                    return "EGRESS_RATE_OR_BUDGET_LIMIT"
                if self.tokens >= 1:
                    if self.strict_grants:
                        assert token is not None
                        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
                        grant = self.grants[digest]
                        grant.remaining -= 1
                        self.ticket_spent[grant.ticket_id] = self.ticket_spent.get(grant.ticket_id, 0) + 1
                    self.tokens -= 1
                    self.requests += 1
                    return None
                wait = (1 - self.tokens) / self.limits.requests_per_second + 0.01
            if (not self.limits.wait_for_rate_slot
                    or time.monotonic() - started + wait > self.limits.max_rate_wait_seconds):
                return "EGRESS_RATE_OR_BUDGET_LIMIT"
            # Never hold the relay lock while waiting. The next iteration
            # rechecks grant expiry, revocation and the shared request cap.
            time.sleep(wait)

    def grant_lease_denial(self, token: str | None) -> str | None:
        """Recheck a reserved grant's lease immediately before upstream I/O.

        The request has already consumed its one-use grant, so this check must
        not call ``grant_denial`` (which would report budget exhaustion).
        """

        if not self.strict_grants:
            return None
        if token is None:
            return "GRANT_REQUIRED"
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self.lock:
            grant = self.grants.get(digest)
            if grant is None:
                return "INVALID_GRANT"
            ticket_id, lease_id = grant.ticket_id, grant.lease_id
            if datetime.now(timezone.utc) >= grant.expires_at or time.monotonic() >= grant.monotonic_deadline:
                return "GRANT_EXPIRED"
        if not self._active_for(ticket_id, lease_id):
            return "GRANT_INACTIVE"
        with self.lock:
            if self.grants.get(digest) is not grant:
                return "INVALID_GRANT"
        return None

    def reserve(self) -> bool:
        return self.reserve_for_request(None, "", "") is None

    def record(self, decision: EgressDecision) -> None:
        with self.lock:
            self.decisions.append(decision)

    def journal_grant(self, token: str | None) -> _Grant | None:
        if token is None:
            return None
        with self.lock:
            return self.grants.get(hashlib.sha256(token.encode("ascii")).hexdigest())

    def pin(self, url: str) -> tuple[str, str, int, str]:
        self.policy.check_window()
        self.policy.check_url(url)
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise PolicyBlocked("only absolute HTTP(S) URLs are permitted")
        path = parsed.path or "/"
        decoded = unquote(path)
        if (
            "\\" in path or "\\" in decoded
            or any(segment == ".." for segment in path.split("/"))
            or any(segment == ".." for segment in decoded.split("/"))
            or re.search(r"%(?:2f|5c|2e|25|3f|23|00|0d|0a)", path, re.I)
        ):
            raise PolicyBlocked("ambiguous encoded or traversing path")
        if any(decoded.startswith(prefix) for prefix in self.policy.policy.excluded_path_prefixes):
            raise PolicyBlocked("decoded path is excluded")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not self.dns_slots.acquire(blocking=False):
            raise PolicyBlocked("DNS resolver capacity exhausted")
        resolved = Event()
        answer: dict[str, object] = {}

        def lookup() -> None:
            try:
                answer["rows"] = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
            except (OSError, ValueError) as exc:
                answer["error"] = exc
            finally:
                self.dns_slots.release()
                resolved.set()

        Thread(target=lookup, name="scope-dns", daemon=True).start()
        if not resolved.wait(self.limits.dns_timeout_seconds):
            raise PolicyBlocked("destination DNS timed out")
        if "error" in answer:
            raise PolicyBlocked("destination DNS could not be resolved") from answer["error"]
        addresses = {
            ipaddress.ip_address(row[4][0])
            for row in answer["rows"]
        }
        if not addresses:
            raise PolicyBlocked("destination DNS returned no address")
        # All answers must be allowed, so a mixed allowed/private DNS response
        # cannot pick whichever address happens to pass a single check.
        if any(
            not (
                any(address in network for network in self.networks)
                if self.networks else address.is_global
            )
            for address in addresses
        ):
            raise PolicyBlocked("destination resolves outside allowed IP networks")
        chosen = sorted(addresses, key=lambda value: (value.version, int(value)))[0]
        return parsed.hostname, parsed.scheme, port, str(chosen)


class ScopedEgressProxy:
    """Running proxy handle returned by :func:`start_egress_proxy`."""

    def __init__(self, server: ThreadingHTTPServer, thread: Thread, state: _State):
        self._server = server
        self._thread = thread
        self._state = state
        self.url = f"http://127.0.0.1:{server.server_port}"

    @property
    def request_count(self) -> int:
        with self._state.lock:
            return self._state.requests

    @property
    def decisions(self) -> tuple[EgressDecision, ...]:
        with self._state.lock:
            return tuple(self._state.decisions)

    @property
    def requires_grant(self) -> bool:
        return self._state.strict_grants

    @property
    def digest_journal(self) -> RelayDigestJournal | None:
        return self._state.journal

    def issue_grant(
        self, ticket: MissionTicket, *, expires_at: datetime, max_requests: int | None = None,
        lease_id: str | None = None, operation: tuple[str, str] | None = None,
        reservation_key: str | None = None,
    ) -> str:
        return self._state.issue_grant(ticket, expires_at=expires_at,
                                       max_requests=max_requests, lease_id=lease_id,
                                       operation=operation, reservation_key=reservation_key)

    def revoke_grant(self, token: str) -> bool:
        return self._state.revoke_grant(token)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


def _handler_type(state: _State) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            self.request.settimeout(state.limits.timeout_seconds)
            super().setup()

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def handle_expect_100(self) -> bool:
            self._send(417, b"EXPECT_NOT_SUPPORTED")
            return False

        def _send(
            self, status: int, body: bytes,
            *, content_type: str = "text/plain; charset=utf-8",
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            self.send_response_only(status)
            for name, value in self._sent_headers(body, content_type, extra_headers):
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        @staticmethod
        def _sent_headers(
            body: bytes, content_type: str,
            extra_headers: tuple[tuple[str, str], ...],
        ) -> tuple[tuple[str, str], ...]:
            fields = [
                ("Content-Type", content_type), ("Content-Length", str(len(body))),
                ("Connection", "close"), ("Cache-Control", "no-store"),
            ]
            fields.extend(
                (name, value) for name, value in extra_headers
                if name.lower() not in _HOP_HEADERS | {
                    "content-type", "content-length", "cache-control",
                }
            )
            return tuple(fields)

        def _reject(self, status: int, code: str, *, url: str = "", ip: str = "") -> None:
            origin = ""
            path = ""
            try:
                parsed = urlsplit(url) if url else None
                if parsed and parsed.scheme and parsed.netloc:
                    origin = canonical_origin(url)
                    path = parsed.path
            except (PolicyBlocked, ValueError):
                pass
            state.record(EgressDecision(self.command, origin, path, status, code, ip))
            self._send(status, code.encode())

        def _validate_target(self) -> tuple[str, str, str, int, str]:
            url = self.path
            if len(url.encode("utf-8", errors="replace")) > 4096:
                raise ValueError("REQUEST_TARGET_TOO_LONG")
            if any(char in url for char in ("\r", "\n", "\t", " ", "#")):
                raise ValueError("MALFORMED_TARGET")
            header_names = [name.lower() for name, _ in self.headers.items()]
            if len(header_names) != len(set(header_names)):
                raise ValueError("DUPLICATE_HEADER")
            if any("\r" in value or "\n" in value for _, value in self.headers.items()):
                raise ValueError("FOLDED_OR_MULTILINE_HEADER")
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.fragment:
                raise ValueError("ABSOLUTE_HTTP_URL_REQUIRED")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("USERINFO_FORBIDDEN")
            try:
                target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError as exc:
                raise ValueError("MALFORMED_PORT") from exc
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                raise ValueError("ONE_HOST_REQUIRED")
            try:
                host_header = urlsplit("//" + hosts[0].strip())
                header_port = host_header.port or (443 if parsed.scheme == "https" else 80)
            except ValueError as exc:
                raise ValueError("MALFORMED_HOST") from exc
            if host_header.username is not None or host_header.password is not None:
                raise ValueError("MALFORMED_HOST")
            if host_header.path or host_header.query or host_header.fragment:
                raise ValueError("MALFORMED_HOST")
            if host_header.hostname != parsed.hostname or header_port != target_port:
                raise ValueError("HOST_TARGET_MISMATCH")
            if (
                self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Upgrade")
                or self.headers.get_all("Proxy-Authorization")
                or self.headers.get_all("Proxy-Connection")
                or self.headers.get_all("TE")
                or self.headers.get_all("Trailer")
            ):
                raise ValueError("AMBIGUOUS_HOP_HEADERS")
            connections = self.headers.get_all("Connection") or []
            if len(connections) > 1 or any(value.lower().strip() != "close" for value in connections):
                raise ValueError("AMBIGUOUS_CONNECTION")
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) > 1:
                raise ValueError("DUPLICATE_CONTENT_LENGTH")
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            hostname, scheme, port, pinned_ip = state.pin(url)
            return hostname, scheme, path, port, pinned_ip

        def _grant_token(self) -> str | None:
            values = self.headers.get_all(GRANT_HEADER) or []
            if len(values) > 1:
                raise ValueError("DUPLICATE_GRANT_HEADER")
            if not values:
                return None
            if _GRANT_FORMAT.fullmatch(values[0]) is None:
                raise ValueError("MALFORMED_GRANT_HEADER")
            return values[0]

        def _forward(self) -> None:
            url = self.path
            try:
                if self.command not in state.limits.allowed_methods:
                    raise ValueError("METHOD_NOT_ALLOWED")
                if self.command not in state.policy.policy.allowed_methods:
                    raise ValueError("METHOD_NOT_ALLOWED")
                grant_token = self._grant_token()
                grant_denial = state.grant_denial(grant_token, self.command, url)
                if grant_denial is not None:
                    self._reject(429 if grant_denial == "GRANT_EXHAUSTED" else 403,
                                 grant_denial, url=url)
                    return
                if (self.command not in {"GET", "HEAD", "OPTIONS"}
                        and not state.policy.policy.allow_mutations
                        and not state.authentication_grant_allowed(grant_token, self.command, url)):
                    raise PolicyBlocked("mutations are not allowed by policy")
                for name, value in state.policy.policy.required_request_headers:
                    seen = self.headers.get_all(name) or []
                    if len(seen) != 1 or seen[0] != value:
                        self._reject(403, "REQUIRED_HEADER_MISSING", url=url)
                        return
                hostname, scheme, path, port, pinned_ip = self._validate_target()
                lengths = self.headers.get_all("Content-Length") or []
                if self.command not in {"GET", "HEAD", "OPTIONS"} and not lengths:
                    raise ValueError("CONTENT_LENGTH_REQUIRED")
                if lengths and not re.fullmatch(r"(?:0|[1-9][0-9]*)", lengths[0]):
                    raise ValueError("INVALID_CONTENT_LENGTH")
                size = int(lengths[0]) if lengths else 0
                if size < 0:
                    raise ValueError("INVALID_CONTENT_LENGTH")
                if self.command in {"GET", "HEAD"} and size:
                    raise ValueError("GET_BODY_NOT_ALLOWED")
                if size > state.limits.max_request_bytes:
                    self._reject(413, "REQUEST_TOO_LARGE", url=url, ip=pinned_ip)
                    return
                reservation_denial = state.reserve_for_request(grant_token, self.command, url)
                if reservation_denial is not None:
                    self._reject(
                        429 if reservation_denial in {"GRANT_EXHAUSTED", "EGRESS_RATE_OR_BUDGET_LIMIT"} else 403,
                        reservation_denial, url=url, ip=pinned_ip,
                    )
                    return
                state.policy.check_window()
                body = self.rfile.read(size) if size else b""
                headers = {
                    name: value for name, value in self.headers.items()
                    if name.lower() not in _HOP_HEADERS | {"host", "content-length", "expect", _GRANT_HEADER_LOWER}
                }
                headers["Host"] = hostname + (f":{port}" if port not in {80, 443} else "")
                headers["Connection"] = "close"
                if size:
                    headers["Content-Length"] = str(size)
                if scheme == "https":
                    connection = _PinnedHTTPSConnection(
                        hostname, port, pinned_ip,
                        state.limits.timeout_seconds, state.tls_context,
                    )
                else:
                    connection = http.client.HTTPConnection(
                        pinned_ip, port, timeout=state.limits.timeout_seconds
                    )
                try:
                    late_denial = state.grant_lease_denial(grant_token)
                    if late_denial is not None:
                        self._reject(403, late_denial, url=url, ip=pinned_ip)
                        return
                    connection.request(self.command, path, body=body, headers=headers)
                    response = connection.getresponse()
                    response_body = response.read(state.limits.max_response_bytes + 1)
                    if len(response_body) > state.limits.max_response_bytes:
                        self._reject(502, "RESPONSE_TOO_LARGE", url=url, ip=pinned_ip)
                        return
                    response_headers = tuple(response.getheaders())
                    locations = [value for name, value in response_headers if name.lower() == "location"]
                    if 300 <= response.status < 400 and locations:
                        if len(locations) != 1:
                            self._reject(403, "AMBIGUOUS_REDIRECT_BLOCKED", url=url, ip=pinned_ip)
                            return
                        redirected = urljoin(url, locations[0])
                        try:
                            state.pin(redirected)
                        except (PolicyBlocked, ValueError):
                            self._reject(403, "SCOPE_REDIRECT_BLOCKED", url=url, ip=pinned_ip)
                            return
                    safe_headers = tuple(
                        (name, value) for name, value in response_headers
                        if name.lower() not in _HOP_HEADERS | {
                            "content-type", "content-length", "cache-control",
                            _PINNED_IP_HEADER_LOWER, _GRANT_HEADER_LOWER,
                            _RECEIPT_HEADER_LOWER,
                        }
                    )
                    content_types = [value for name, value in response_headers if name.lower() == "content-type"]
                    content_type = content_types[0] if content_types else "application/octet-stream"
                    extra_headers = safe_headers + ((PINNED_IP_HEADER, pinned_ip),)
                    if state.journal is not None:
                        grant = state.journal_grant(grant_token)
                        if (grant is None or grant.lease_id is None
                                or grant.reservation_key is None or grant_token is None):
                            self._reject(502, "RELAY_JOURNAL_BINDING_MISSING", url=url, ip=pinned_ip)
                            return
                        receipt = secrets.token_urlsafe(24)
                        extra_headers += ((RECEIPT_HEADER, receipt),)
                        try:
                            state.journal.record_forward(
                                receipt=receipt, grant_token=grant_token,
                                reservation_key=grant.reservation_key,
                                ticket_id=grant.ticket_id, lease_id=grant.lease_id,
                                method=self.command, url=url,
                                request_headers=tuple(
                                    (name, value) for name, value in self.headers.items()
                                    if name.lower() != _GRANT_HEADER_LOWER
                                ),
                                request_body=body, status=response.status,
                                response_headers=self._sent_headers(
                                    response_body, content_type, extra_headers,
                                ),
                                response_body=response_body, pinned_ip=pinned_ip,
                            )
                        except Exception:
                            self._reject(502, "RELAY_JOURNAL_UNAVAILABLE", url=url, ip=pinned_ip)
                            return
                    self._send(
                        response.status, response_body,
                        content_type=content_type, extra_headers=extra_headers,
                    )
                    state.record(EgressDecision(self.command, canonical_origin(url), urlsplit(url).path, response.status, "FORWARDED", pinned_ip))
                finally:
                    connection.close()
            except PolicyBlocked as exc:
                self._reject(403, "SCOPE_POLICY_BLOCKED", url=url)
            except (socket.timeout, TimeoutError):
                self._reject(504, "UPSTREAM_TIMEOUT", url=url)
            except (OSError, ssl.SSLError, http.client.HTTPException):
                self._reject(502, "UPSTREAM_UNAVAILABLE", url=url)
            except (ValueError, OverflowError) as exc:
                self._reject(400, str(exc), url=url)

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            self._forward()

        def do_HEAD(self) -> None:  # noqa: N802
            self._forward()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._forward()

        def do_POST(self) -> None:  # noqa: N802
            self._forward()

        def do_PUT(self) -> None:  # noqa: N802
            self._forward()

        def do_PATCH(self) -> None:  # noqa: N802
            self._forward()

        def do_DELETE(self) -> None:  # noqa: N802
            self._forward()

        def do_CONNECT(self) -> None:  # noqa: N802
            self._reject(405, "OPAQUE_CONNECT_DISABLED")

    return Handler


@contextmanager
def start_egress_proxy(
    policy: EngagementPolicy,
    limits: EgressLimits | None = None,
    *,
    tls_context: ssl.SSLContext | None = None,
    strict_grants: bool = False,
    ticket_admission: Callable[[MissionTicket], bool] | None = None,
    grant_active: Callable[[str], bool | str] | None = None,
    journal: RelayDigestJournal | None = None,
) -> Iterator[ScopedEgressProxy]:
    """Start a loopback relay; the caller must firewall workers to this port."""

    state = _State(policy, limits or EgressLimits(), tls_context,
                   strict_grants=strict_grants, ticket_admission=ticket_admission,
                   grant_active=grant_active, journal=journal)
    class RelayHTTPServer(ThreadingHTTPServer):
        # A concurrent burst must reach the grant counter, where the one-use
        # decision is atomic, instead of being reset by the socket backlog.
        request_queue_size = 128

    server = RelayHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="scope-egress-proxy", daemon=True)
    thread.start()
    proxy = ScopedEgressProxy(server, thread, state)
    try:
        yield proxy
    finally:
        proxy.close()
