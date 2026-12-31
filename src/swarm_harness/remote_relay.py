"""Ticket-bound HTTP executor for a worker on a relay-only Docker network.

The relay performs DNS pinning and admission. The container network, not this
class, prevents a compromised worker from opening an independent target socket.
"""

from __future__ import annotations

from threading import RLock
from typing import Callable, Mapping
from urllib.parse import urlsplit

from .contracts import MissionTicket
from .policy import PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor, _GRANT_TOKEN


class RemoteRelayExecutor(ProxiedHttpExecutor):
    """Use the existing checked proxy request path with a remote relay bridge.

    A grant is mandatory. This deliberately does not instantiate a local
    ``ScopedEgressProxy`` in the worker's process or accept a target socket.
    """

    def __init__(
        self,
        policy: PolicyEnforcer,
        relay_url: str,
        grant: str,
        *,
        reserve_request: Callable[[MissionTicket, str, str, str], None],
        auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None] | None = None,
        timeout: float = 10.0,
        max_response_bytes: int = 1024 * 1024,
        capture_scoped_redirect: bool = False,
    ) -> None:
        parsed = urlsplit(relay_url)
        if parsed.scheme != "http" or not parsed.hostname or not parsed.port or parsed.path not in {"", "/"}:
            raise ValueError("An explicit HTTP relay host and port are required")
        if _GRANT_TOKEN.fullmatch(grant) is None:
            raise ValueError("A valid ticket grant is required")
        if (not callable(reserve_request) or timeout <= 0 or max_response_bytes < 1
                or type(capture_scoped_redirect) is not bool):
            raise ValueError("Invalid transport limits or reservation callback")
        self.policy = policy
        self.proxy = None  # The relay lives outside this worker process.
        self.reserve_request = reserve_request
        self.grant_for_ticket = lambda _ticket: grant
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.auth_guard = auth_guard
        self._capture_scoped_redirect = capture_scoped_redirect
        self._proxy_host = parsed.hostname
        self._proxy_port = parsed.port
        self._requests = 0
        self._lock = RLock()
