"""Pinned, machine-readable program constraints for exact-origin admission.

A wildcard in a bounty brief is an upper bound on eligible hostnames, not a
runtime egress rule. The controller must choose and persist exact origins.
This module deliberately does not fetch a changing web page or infer that a
third-party service is in scope from a branded hostname.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import re
from typing import Mapping
from urllib.parse import urlsplit


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HEADER_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,63}\Z")
_PROFILE_FIELDS = frozenset({
    "schema", "program_id", "source_url", "source_last_updated",
    "reviewed_at", "dns_wildcards", "named_non_dns_scope",
    "required_researcher_header", "reward_eligible_email_domain",
    "program_prohibitions", "local_pilot_defaults",
})
_PILOT_FIELDS = frozenset({
    "allowed_actions", "allowed_methods", "max_requests",
    "max_requests_per_second", "max_request_burst", "max_concurrency",
    "max_model_cost_usd", "allow_mutations",
})
TRUSTED_SKINCLUB_PROFILE_SHA256 = "5ccf303e737c73e78327af24c7b9d95bfc7fe6d0def9db3b8974809c64d1519f"
TRUSTED_SKINCLUB_SOURCE_URL = "https://bugcrowd.com/engagements/skinclub-public"


class BriefGateDenied(ValueError):
    """The selected origin or run bounds exceed the reviewed program profile."""


@dataclass(frozen=True, slots=True)
class PilotBounds:
    """Conservative local defaults, never claims about the program's limits."""

    allowed_actions: tuple[str, ...]
    allowed_methods: tuple[str, ...]
    max_requests: int
    max_requests_per_second: Decimal
    max_request_burst: int
    max_concurrency: int
    max_model_cost_usd: Decimal
    allow_mutations: bool


@dataclass(frozen=True, slots=True)
class ProgramProfile:
    program_id: str
    source_url: str
    source_last_updated: datetime
    reviewed_at: datetime
    dns_wildcards: tuple[str, ...]
    named_non_dns_scope: tuple[str, ...]
    required_researcher_header: str
    reward_eligible_email_domain: str
    program_prohibitions: tuple[str, ...]
    pilot: PilotBounds
    sha256: str

    @classmethod
    def load(cls, path: str | Path) -> "ProgramProfile":
        raw = Path(path).read_bytes()
        if len(raw) > 16 * 1024:
            raise BriefGateDenied("program profile exceeds size limit")
        try:
            data = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BriefGateDenied("program profile is not UTF-8 JSON") from exc
        if not isinstance(data, dict) or set(data) != _PROFILE_FIELDS or data["schema"] != "conquer-program-profile-v1":
            raise BriefGateDenied("program profile schema disagrees")
        if not isinstance(data["local_pilot_defaults"], dict) or set(data["local_pilot_defaults"]) != _PILOT_FIELDS:
            raise BriefGateDenied("local pilot defaults schema disagrees")
        pilot = data["local_pilot_defaults"]

        def strings(value: object, *, required: bool = True) -> tuple[str, ...]:
            if not isinstance(value, list) or (required and not value) or any(
                not isinstance(item, str) or not item or len(item) > 512 for item in value
            ) or len(set(value)) != len(value):
                raise BriefGateDenied("program profile contains an invalid list")
            return tuple(value)

        try:
            source_updated = datetime.fromisoformat(data["source_last_updated"].replace("Z", "+00:00"))
            reviewed = datetime.fromisoformat(data["reviewed_at"].replace("Z", "+00:00"))
            rate = Decimal(str(pilot["max_requests_per_second"]))
            model = Decimal(str(pilot["max_model_cost_usd"]))
        except (TypeError, ValueError, AttributeError, InvalidOperation) as exc:
            raise BriefGateDenied("program profile dates or budgets are invalid") from exc
        wildcards = strings(data["dns_wildcards"])
        if (source_updated.tzinfo is None or reviewed.tzinfo is None
                or not isinstance(data["program_id"], str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,63}", data["program_id"])
                or not isinstance(data["source_url"], str)
                or not data["source_url"].startswith("https://bugcrowd.com/engagements/")
                or any(not item.startswith("*.") or not _valid_host(item[2:]) for item in wildcards)
                or not isinstance(data["required_researcher_header"], str)
                or data["required_researcher_header"].lower() != "x-bug-bounty"
                or not isinstance(data["reward_eligible_email_domain"], str)
                or not _valid_host(data["reward_eligible_email_domain"])
                or not isinstance(pilot["allow_mutations"], bool)
                or pilot["allow_mutations"]
                or not isinstance(pilot["max_requests"], int)
                or isinstance(pilot["max_requests"], bool)
                or not 1 <= pilot["max_requests"] <= 1000
                or not isinstance(pilot["max_request_burst"], int)
                or isinstance(pilot["max_request_burst"], bool)
                or not 1 <= pilot["max_request_burst"] <= pilot["max_requests"]
                or not isinstance(pilot["max_concurrency"], int)
                or isinstance(pilot["max_concurrency"], bool)
                or not 1 <= pilot["max_concurrency"] <= 4
                or not rate.is_finite() or not Decimal("0") < rate <= Decimal("1")
                or not model.is_finite() or not Decimal("0") <= model <= Decimal("3")):
            raise BriefGateDenied("program profile contains unsafe values")
        actions = strings(pilot["allowed_actions"])
        methods = strings(pilot["allowed_methods"])
        if set(actions) != {"authenticate", "read", "reason"} or set(methods) != {"GET", "HEAD", "POST"}:
            raise BriefGateDenied("pilot action or method classes disagree")
        return cls(
            program_id=data["program_id"], source_url=data["source_url"],
            source_last_updated=source_updated, reviewed_at=reviewed,
            dns_wildcards=wildcards,
            named_non_dns_scope=strings(data["named_non_dns_scope"]),
            required_researcher_header=data["required_researcher_header"],
            reward_eligible_email_domain=data["reward_eligible_email_domain"],
            program_prohibitions=strings(data["program_prohibitions"]),
            pilot=PilotBounds(
                allowed_actions=actions, allowed_methods=methods,
                max_requests=pilot["max_requests"],
                max_requests_per_second=rate,
                max_request_burst=pilot["max_request_burst"],
                max_concurrency=pilot["max_concurrency"],
                max_model_cost_usd=model,
                allow_mutations=False,
            ),
            sha256=hashlib.sha256(raw).hexdigest(),
        )

    def select_exact_origins(self, origins: tuple[str, ...]) -> tuple[str, ...]:
        """Validate chosen HTTPS subdomains; never turn wildcards into egress grants."""

        if not origins or len(origins) > 32 or len(set(origins)) != len(origins):
            raise BriefGateDenied("one to 32 distinct exact origins are required")
        selected: list[str] = []
        for origin in origins:
            if not isinstance(origin, str) or len(origin) > 255:
                raise BriefGateDenied("selected origin has an invalid shape")
            try:
                parsed = urlsplit(origin)
                port = parsed.port
            except ValueError as exc:
                raise BriefGateDenied("selected origin URL is malformed") from exc
            if (parsed.scheme != "https" or parsed.username or parsed.password
                    or parsed.path or parsed.query or parsed.fragment
                    or port not in {None, 443}
                    or not parsed.hostname or parsed.hostname.endswith(".")):
                raise BriefGateDenied("selected origin must be an exact HTTPS origin")
            host = parsed.hostname.lower()
            if not _valid_host(host) or not any(
                host.endswith("." + wildcard[2:]) and host != wildcard[2:]
                for wildcard in self.dns_wildcards
            ):
                raise BriefGateDenied("selected origin is outside reviewed DNS wildcards")
            selected.append(f"https://{host}:443")
        if len(set(selected)) != len(selected):
            raise BriefGateDenied("selected origins normalize to duplicates")
        return tuple(selected)

    def check_researcher_header(self, headers: Mapping[str, str], username: str) -> None:
        """Require the brief's researcher marker before a target request."""

        if not isinstance(username, str) or _HEADER_VALUE.fullmatch(username) is None:
            raise BriefGateDenied("Bugcrowd username has an invalid marker shape")
        values = [value for name, value in headers.items()
                  if name.lower() == self.required_researcher_header.lower()]
        if values != [username]:
            raise BriefGateDenied("X-Bug-Bounty marker is missing or disagrees")

    def check_pilot_bounds(
        self, *, actions: tuple[str, ...], methods: tuple[str, ...],
        max_requests: int, requests_per_second: Decimal, burst: int,
        concurrency: int, model_cost_usd: Decimal, allow_mutations: bool,
    ) -> None:
        if (not isinstance(max_requests, int) or isinstance(max_requests, bool)
                or not isinstance(burst, int) or isinstance(burst, bool)
                or not isinstance(concurrency, int) or isinstance(concurrency, bool)
                or not isinstance(requests_per_second, Decimal)
                or not requests_per_second.is_finite()
                or not isinstance(model_cost_usd, Decimal)
                or not model_cost_usd.is_finite()
                or not isinstance(allow_mutations, bool)
                or not actions or not set(actions).issubset(self.pilot.allowed_actions)
                or not methods or not set(methods).issubset(self.pilot.allowed_methods)
                or max_requests > self.pilot.max_requests or max_requests < 1
                or requests_per_second > self.pilot.max_requests_per_second
                or requests_per_second <= 0
                or burst > self.pilot.max_request_burst or burst < 1
                or concurrency > self.pilot.max_concurrency or concurrency < 1
                or model_cost_usd > self.pilot.max_model_cost_usd or model_cost_usd < 0
                or allow_mutations):
            raise BriefGateDenied("run exceeds reviewed local pilot bounds")


def _valid_host(host: str) -> bool:
    return (
        len(host) <= 253 and "." in host
        and all(_DNS_LABEL.fullmatch(label) is not None for label in host.split("."))
    )


def load_trusted_skinclub_profile(path: str | Path) -> ProgramProfile:
    """Require an independently code-pinned review, not two matching config files."""

    profile = ProgramProfile.load(path)
    if (profile.sha256 != TRUSTED_SKINCLUB_PROFILE_SHA256
            or profile.source_url != TRUSTED_SKINCLUB_SOURCE_URL
            or profile.program_id != "bugcrowd-skinclub-public"):
        raise BriefGateDenied("program profile differs from the code-pinned review")
    return profile
