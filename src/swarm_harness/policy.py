"""Deterministic ticket and request admission for an engagement."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping
from urllib.parse import urlsplit

from .contracts import EngagementPolicy, MissionTicket


class PolicyBlocked(Exception):
    """An action is outside the operator's explicit engagement policy."""


def canonical_origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise PolicyBlocked("Only absolute HTTP(S) URLs are permitted")
    if parsed.username is not None or parsed.password is not None:
        raise PolicyBlocked("URL userinfo is forbidden")
    if parsed.fragment:
        raise PolicyBlocked("URL fragments are not part of HTTP scope")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise PolicyBlocked("Invalid URL port") from exc
    host = parsed.hostname.lower().rstrip(".")
    return f"{parsed.scheme}://{host}:{port}"


def canonical_path(url: str) -> str:
    """Reject path forms whose normalization depends on an intermediary.

    An explicitly scoped protocol module may later support encoded paths with
    target-specific rules. The default HTTP transport fails closed.
    """
    path = urlsplit(url).path or "/"
    if "%" in path or "\\" in path or "//" in path:
        raise PolicyBlocked("Ambiguous path encoding or separator is forbidden")
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise PolicyBlocked("Dot segments are forbidden in scoped paths")
    return path


@dataclass(frozen=True, slots=True)
class PinnedDestination:
    origin: str
    hostname: str
    port: int
    ip_address: str


class PolicyEnforcer:
    def __init__(self, policy: EngagementPolicy):
        self.policy = policy
        self.origins = frozenset(canonical_origin(item) for item in policy.allowed_origins)
        self.networks = tuple(ipaddress.ip_network(item, strict=False) for item in policy.allowed_ip_networks)

    def check_ticket(self, ticket: MissionTicket, now: datetime | None = None) -> None:
        if ticket.engagement_id != self.policy.engagement_id:
            raise PolicyBlocked("Ticket belongs to another engagement")
        if ticket.persona not in self.policy.allowed_personas:
            raise PolicyBlocked("Persona not authorized")
        if not set(ticket.permitted_actions).issubset(self.policy.allowed_actions):
            raise PolicyBlocked("Ticket action not authorized")
        if ticket.request_budget > self.policy.max_requests:
            raise PolicyBlocked("Ticket exceeds engagement request budget")
        operations = ticket.request_allowlist or (("GET", ticket.target_url),)
        if any(method not in self.policy.allowed_methods for method, _url in operations):
            raise PolicyBlocked("Ticket method is outside engagement scope")
        if not self.policy.allow_mutations and any(
            method not in {"GET", "HEAD", "OPTIONS"}
            and not (method == "POST" and url in self.policy.authentication_urls
                     and "authenticate" in ticket.permitted_actions)
            for method, url in operations
        ):
            raise PolicyBlocked("Ticket mutation is outside read-only policy")
        if ticket.persistent_action and not self.policy.allow_mutations:
            raise PolicyBlocked("Persistent mutation not authorized")
        self.check_window(now)
        self.check_url(ticket.target_url)

    def check_window(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        if self.policy.starts_at and now < self.policy.starts_at:
            raise PolicyBlocked("Engagement window has not started")
        if self.policy.ends_at and now >= self.policy.ends_at:
            raise PolicyBlocked("Engagement window has ended")

    def check_url(self, url: str) -> None:
        if canonical_origin(url) not in self.origins:
            raise PolicyBlocked("Origin is outside engagement scope")
        path = canonical_path(url)
        if any(path.startswith(prefix) for prefix in self.policy.excluded_path_prefixes):
            raise PolicyBlocked("Path is excluded")

    def bind_required_headers(self, supplied: Mapping[str, str] | None) -> dict[str, str]:
        """Include exact engagement markers in captured outbound requests."""

        headers = dict(supplied or {})
        lowered = [name.lower() for name in headers]
        if len(set(lowered)) != len(lowered):
            raise PolicyBlocked("Duplicate case-insensitive header names are forbidden")
        for name, value in self.policy.required_request_headers:
            existing = next((key for key in headers if key.lower() == name.lower()), None)
            if existing is not None:
                if headers[existing] != value:
                    raise PolicyBlocked("Required engagement header conflicts with the policy")
            else:
                headers[name] = value
        return headers

    def authentication_post_allowed(
        self, ticket: MissionTicket, method: str, url: str, action: str,
    ) -> bool:
        return (
            method.upper() == "POST" and action == "authenticate"
            and url in self.policy.authentication_urls
            and "authenticate" in ticket.permitted_actions
            and ("POST", url) in ticket.request_allowlist
        )

    def check_request(
        self,
        ticket: MissionTicket,
        url: str,
        method: str,
        action: str,
        now: datetime | None = None,
    ) -> PinnedDestination:
        self.check_ticket(ticket, now)
        if set(ticket.permitted_tools) == {"routerhub_chat"}:
            raise PolicyBlocked("Model-only ticket cannot issue HTTP")
        self.check_url(url)
        if action not in ticket.permitted_actions:
            raise PolicyBlocked("Action is not permitted by ticket")
        if method.upper() not in self.policy.allowed_methods:
            raise PolicyBlocked("HTTP method is outside engagement scope")
        permitted_requests = ticket.request_allowlist or (("GET", ticket.target_url),)
        if (method.upper(), url) not in permitted_requests:
            raise PolicyBlocked("Request is not permitted by ticket")
        if (method.upper() not in {"GET", "HEAD", "OPTIONS"}
                and not self.policy.allow_mutations
                and not self.authentication_post_allowed(ticket, method, url, action)):
            raise PolicyBlocked("HTTP mutation is not authorized")
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addresses = {
            ipaddress.ip_address(row[4][0])
            for row in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        }
        if not addresses:
            raise PolicyBlocked("No resolved destination")
        forbidden = [addr for addr in addresses if not self._ip_allowed(addr)]
        if forbidden:
            raise PolicyBlocked("DNS resolved an out-of-scope address")
        chosen = sorted(addresses, key=lambda value: (value.version, int(value)))[0]
        return PinnedDestination(canonical_origin(url), hostname, port, str(chosen))

    def _ip_allowed(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if address == ipaddress.ip_address("169.254.169.254"):
            return False
        if self.networks:
            return any(address in network for network in self.networks)
        return address.is_global
