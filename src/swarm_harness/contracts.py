"""Versioned control-plane contracts. Models propose; code admits and verifies."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import math
import re
from typing import Any
from uuid import uuid4


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class TicketStatus(StrEnum):
    READY = "READY"
    LEASED = "LEASED"
    OBSERVED = "OBSERVED"
    PLANNED = "PLANNED"
    REJECTED = "REJECTED"
    CANDIDATE = "CANDIDATE"
    CLEAN = "CLEAN"
    BLOCKED = "BLOCKED"
    INCOMPLETE = "INCOMPLETE"
    EXHAUSTED = "EXHAUSTED"


class CandidateStatus(StrEnum):
    CANDIDATE = "CANDIDATE"
    NEEDS_VERIFICATION = "NEEDS_VERIFICATION"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"


class Capability(StrEnum):
    ACCESS_CONTROL = "access_control"
    BUSINESS_LOGIC = "business_logic"
    INPUT_HANDLING = "input_handling"
    CLIENT_SIDE = "client_side"
    FILE_HANDLING = "file_handling"
    PROTOCOL = "protocol"
    RACE_STATE = "race_state"


class CapabilityState(StrEnum):
    PLANNED = "PLANNED"
    IMPLEMENTED = "IMPLEMENTED"
    DEMONSTRATED = "DEMONSTRATED"


@dataclass(frozen=True, slots=True)
class EngagementPolicy:
    engagement_id: str
    allowed_origins: tuple[str, ...]
    allowed_personas: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    allowed_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
    required_request_headers: tuple[tuple[str, str], ...] = ()
    authentication_urls: tuple[str, ...] = ()
    engagement_contract_sha256: str | None = None
    excluded_path_prefixes: tuple[str, ...] = ()
    allowed_ip_networks: tuple[str, ...] = ()
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    max_requests: int = 100
    max_model_cost_usd: float = 0.0
    max_concurrency: int = 2
    allow_mutations: bool = False
    artifact_retention_days: int = 7
    max_requests_per_second: float | None = None
    max_request_burst: int | None = None
    max_tickets: int = 1000
    max_ticket_depth: int = 32

    def __post_init__(self) -> None:
        if not self.allowed_origins or not self.allowed_personas or not self.allowed_actions:
            raise ValueError("An engagement needs explicit origins, personas, and actions")
        if (not self.allowed_methods or len(set(self.allowed_methods)) != len(self.allowed_methods)
                or any(method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
                       for method in self.allowed_methods)):
            raise ValueError("Engagement methods must be explicit standard HTTP methods")
        if (len(set(self.authentication_urls)) != len(self.authentication_urls)
                or any(not isinstance(url, str) or not url.startswith(("http://", "https://"))
                       for url in self.authentication_urls)):
            raise ValueError("Authentication URLs must be explicit absolute URLs")
        if any(not isinstance(name, str) or not isinstance(value, str)
               for name, value in self.required_request_headers):
            raise ValueError("Required request headers must be strings")
        header_names = [name.lower() for name, _value in self.required_request_headers]
        if (len(header_names) > 4 or len(set(header_names)) != len(header_names)
                or any(not re.fullmatch(r"X-[A-Za-z0-9-]{1,63}", name)
                       or name.lower().startswith(("x-swarm-", "x-forwarded-", "x-original-", "x-rewrite-"))
                       or any(marker in name.lower() for marker in ("key", "token", "secret", "auth", "cookie"))
                       or not 1 <= len(value) <= 128
                       or any(not 32 <= ord(char) <= 126 for char in value)
                       for name, value in self.required_request_headers)):
            raise ValueError("Required request headers must be bounded non-secret X- markers")
        if (self.engagement_contract_sha256 is not None
                and (not isinstance(self.engagement_contract_sha256, str)
                     or len(self.engagement_contract_sha256) != 64
                     or any(char not in "0123456789abcdef"
                            for char in self.engagement_contract_sha256))):
            raise ValueError("Live engagement contract digest must be SHA-256")
        if (
            self.max_requests < 1 or self.max_concurrency < 1
            or not math.isfinite(self.max_model_cost_usd) or self.max_model_cost_usd < 0
        ):
            raise ValueError("Invalid engagement budget")
        if (not isinstance(self.max_tickets, int) or isinstance(self.max_tickets, bool)
                or not 1 <= self.max_tickets <= 100_000
                or not isinstance(self.max_ticket_depth, int)
                or isinstance(self.max_ticket_depth, bool)
                or not 1 <= self.max_ticket_depth <= 64):
            raise ValueError("Invalid durable ticket or prerequisite depth limit")
        if (self.max_requests_per_second is None) != (self.max_request_burst is None):
            raise ValueError("Request rate and burst caps must be specified together")
        if self.max_requests_per_second is not None:
            if (
                not isinstance(self.max_requests_per_second, (int, float))
                or isinstance(self.max_requests_per_second, bool)
                or not math.isfinite(self.max_requests_per_second)
                or self.max_requests_per_second <= 0
                or not isinstance(self.max_request_burst, int)
                or isinstance(self.max_request_burst, bool)
                or not 1 <= self.max_request_burst <= self.max_requests
            ):
                raise ValueError("Invalid engagement request rate or burst cap")
        if self.starts_at and self.starts_at.tzinfo is None:
            raise ValueError("starts_at must be timezone aware")
        if self.ends_at and self.ends_at.tzinfo is None:
            raise ValueError("ends_at must be timezone aware")
        if self.starts_at and self.ends_at and self.ends_at <= self.starts_at:
            raise ValueError("Engagement window is empty")

    def to_record(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("starts_at", "ends_at"):
            if data[key] is not None:
                data[key] = data[key].isoformat()
        return data


@dataclass(frozen=True, slots=True)
class MissionTicket:
    engagement_id: str
    target_url: str
    persona: str
    hypothesis: str
    permitted_tools: tuple[str, ...]
    permitted_actions: tuple[str, ...]
    expected_evidence: tuple[str, ...]
    success_criterion: str
    stop_criterion: str
    request_budget: int
    request_allowlist: tuple[tuple[str, str], ...] = ()
    prerequisites: tuple[str, ...] = ()
    resource_locks: tuple[str, ...] = ()
    priority: int = 0
    persistent_action: bool = False
    idempotency_key: str = field(default_factory=lambda: str(uuid4()))
    ticket_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        if not self.hypothesis or not self.success_criterion or not self.stop_criterion:
            raise ValueError("Ticket needs hypothesis, success and stop criteria")
        if self.request_budget < 1 or not self.permitted_actions or not self.permitted_tools:
            raise ValueError("Ticket needs a positive budget, tools and actions")
        if any(method != method.upper() or not url for method, url in self.request_allowlist):
            raise ValueError("Ticket request allowlist needs uppercase methods and URLs")

    def to_record(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Observation:
    engagement_id: str
    ticket_id: str
    persona: str
    source: str
    artifact_sha256: str
    summary: str
    confidence: str
    observed_at: datetime = field(default_factory=utc_now)
    observation_id: str = field(default_factory=lambda: str(uuid4()))


@dataclass(frozen=True, slots=True)
class Candidate:
    engagement_id: str
    ticket_id: str
    protected_effect: str
    proof_artifacts: tuple[str, ...]
    control_artifacts: tuple[str, ...]
    baseline_artifacts: tuple[str, ...]
    owner_persona: str
    attacker_persona: str
    candidate_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        if not self.protected_effect or not self.proof_artifacts:
            raise ValueError("A candidate needs a protected effect and proof artifacts")
