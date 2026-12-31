"""A pinned, policy checked HTTP/1.1 transport with exact exchange capture."""

from __future__ import annotations

import http.client
import hashlib
import json
import socket
import ssl
from dataclasses import dataclass
from threading import RLock
from typing import Callable, Mapping
from urllib.parse import urlsplit

from .contracts import MissionTicket
from .policy import PolicyEnforcer


_SESSION_LOCK = RLock()
_BOUND_BEARER: dict[tuple[str, str], str] = {}


def _bind_local_login(engagement_id: str, persona: str, body: bytes) -> None:
    """Bind only the known local fixture login shape to a ticket persona."""
    from .policy import PolicyBlocked

    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise PolicyBlocked("Login body cannot be bound to a persona") from exc
    if not isinstance(payload, dict) or payload.get("username") != persona:
        raise PolicyBlocked("Login identity differs from ticket persona")


def _register_local_token(engagement_id: str, persona: str, response_body: bytes) -> None:
    from .policy import PolicyBlocked

    try:
        payload = json.loads(response_body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise PolicyBlocked("Login response cannot be bound to a persona") from exc
    if not isinstance(payload, dict) or payload.get("user") != persona or payload.get("token_type") != "Bearer":
        raise PolicyBlocked("Login response identity differs from ticket persona")
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise PolicyBlocked("Login response lacks a usable Bearer token")
    digest = hashlib.sha256(token.encode()).hexdigest()
    with _SESSION_LOCK:
        _BOUND_BEARER[(engagement_id, digest)] = persona


def _check_bound_auth(engagement_id: str, persona: str, headers: Mapping[str, str]) -> None:
    from .policy import PolicyBlocked

    supplied = {key.lower(): value for key, value in headers.items()}
    if "cookie" in supplied:
        raise PolicyBlocked("Cookie sessions need an explicit persona session broker")
    auth = supplied.get("authorization")
    if auth is None:
        return
    if not auth.startswith("Bearer "):
        raise PolicyBlocked("Authorization scheme needs an explicit persona session broker")
    digest = hashlib.sha256(auth[7:].encode()).hexdigest()
    with _SESSION_LOCK:
        bound = _BOUND_BEARER.get((engagement_id, digest))
    if bound != persona:
        raise PolicyBlocked("Bearer token is not bound to ticket persona")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(hostname, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclass(frozen=True, slots=True)
class CapturedExchange:
    method: str
    url: str
    request_headers: tuple[tuple[str, str], ...]
    request_body: bytes
    status: int
    response_headers: tuple[tuple[str, str], ...]
    response_body: bytes
    pinned_ip: str

    def artifact_bytes(self) -> bytes:
        # Local proof artifacts are JSON with reversible byte encoding. Storage
        # permissions and report redaction are enforced by the artifact store.
        import base64

        return json.dumps(
            {
                "method": self.method,
                "url": self.url,
                "request_headers": self.request_headers,
                "request_body_b64": base64.b64encode(self.request_body).decode(),
                "status": self.status,
                "response_headers": self.response_headers,
                "response_body_b64": base64.b64encode(self.response_body).decode(),
                "pinned_ip": self.pinned_ip,
            },
            sort_keys=True,
        ).encode()


class HttpExecutor:
    def __init__(
        self,
        policy: PolicyEnforcer,
        timeout: float = 10.0,
        max_response_bytes: int = 1024 * 1024,
        reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
        auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None] | None = None,
    ):
        self.policy = policy
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.reserve_request = reserve_request
        # A broker may authorize its own scoped credentials. Without one, the
        # fixture's existing Bearer binding remains the fail-closed default.
        self.auth_guard = auth_guard
        self._requests = 0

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
        if not {"http", "http_executor"}.intersection(ticket.permitted_tools):
            from .policy import PolicyBlocked

            raise PolicyBlocked("HTTP executor is not permitted by ticket")
        if self._requests >= min(ticket.request_budget, self.policy.policy.max_requests):
            from .policy import PolicyBlocked

            raise PolicyBlocked("Request budget exhausted")
        destination = self.policy.check_request(ticket, url, method, action)
        parsed = urlsplit(url)
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        request_headers = self.policy.bind_required_headers(headers)
        normalized_names = [name.lower() for name in request_headers]
        if len(normalized_names) != len(set(normalized_names)):
            from .policy import PolicyBlocked

            raise PolicyBlocked("Duplicate case-insensitive header names are forbidden")
        restricted = {
            "host", "connection", "content-length", "transfer-encoding", "proxy-authorization",
            "forwarded", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
            "x-original-url", "x-rewrite-url", "x-http-method-override", "x-method-override",
            "x-original-method", "x-forwarded-prefix",
        }
        if any(name.lower() in restricted for name in request_headers):
            from .policy import PolicyBlocked

            raise PolicyBlocked("Low-level routing or framing headers require a separate protocol ticket")
        if self.auth_guard is None:
            _check_bound_auth(ticket.engagement_id, ticket.persona, request_headers)
        else:
            self.auth_guard(ticket, request_headers, url)
        if self.auth_guard is None and method.upper() == "POST" and parsed.path == "/login":
            _bind_local_login(ticket.engagement_id, ticket.persona, body)
        request_headers["Host"] = destination.hostname + (
            f":{destination.port}" if destination.port not in {80, 443} else ""
        )
        request_headers["Connection"] = "close"
        if parsed.scheme == "https":
            connection = _PinnedHTTPSConnection(
                destination.hostname, destination.port, destination.ip_address, self.timeout
            )
        else:
            connection = http.client.HTTPConnection(destination.ip_address, destination.port, timeout=self.timeout)
        if self.reserve_request is not None:
            self.reserve_request(ticket, method.upper(), url, action)
        self._requests += 1
        try:
            connection.request(method.upper(), path, body=body, headers=request_headers)
            response = connection.getresponse()
            response_body = response.read(self.max_response_bytes + 1)
            if len(response_body) > self.max_response_bytes:
                raise ValueError("Response exceeded capture limit")
            captured = CapturedExchange(
                method.upper(),
                url,
                tuple(request_headers.items()),
                body,
                response.status,
                tuple(response.getheaders()),
                response_body,
                destination.ip_address,
            )
            if (self.auth_guard is None and method.upper() == "POST"
                    and parsed.path == "/login" and captured.status == 200):
                _register_local_token(ticket.engagement_id, ticket.persona, response_body)
            return captured
        finally:
            connection.close()
