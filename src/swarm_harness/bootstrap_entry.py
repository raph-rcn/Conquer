"""Secret-free, code-reviewed admission for one anonymous HTTPS GET."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from .anonymous_bootstrap import bootstrap_seed
from .contracts import EngagementPolicy
from .coordination import RunSummary
from .isolated_coordination import (
    DockerComposeRpcLeaseWorker, IsolationUnavailable, run_isolated_coordinator,
)
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .program_brief import BriefGateDenied, load_trusted_skinclub_profile
from .storage import PostgresStore


_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_MARKER = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ISSUER = object()


@dataclass(frozen=True, slots=True)
class BootstrapConfig:
    policy: EngagementPolicy
    origin: str
    pinned_ips: tuple[str, ...]
    profile_source_url: str
    profile_sha256: str
    config_sha256: str

    @property
    def seed(self):
        return bootstrap_seed(self.policy)


@dataclass(frozen=True, slots=True)
class BootstrapReview:
    config_sha256: str
    profile_sha256: str
    _issuer: object = field(repr=False)


def _pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in rows:
        if key in result:
            raise ValueError("Duplicate bootstrap JSON key")
        result[key] = value
    return result


def _date(value: object, name: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a timezone-aware ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} is malformed") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} needs a timezone offset")
    return parsed


def load_bootstrap_config(path: str | Path, *, allow_loopback_fixture: bool = False) -> BootstrapConfig:
    """Parse bounded JSON only; neither DNS nor target credentials are consulted."""

    raw = Path(path).read_bytes()
    if not 1 <= len(raw) <= 8192:
        raise ValueError("Anonymous bootstrap config exceeds 8 KiB")
    try:
        row = json.loads(raw, object_pairs_hook=_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Anonymous bootstrap config is not UTF-8 JSON") from exc
    if not isinstance(row, dict) or set(row) != {
        "version", "engagement_id", "origin", "pinned_ips", "starts_at", "ends_at",
        "max_requests_per_second", "researcher_marker", "program_brief",
    } or type(row["version"]) is not int or row["version"] != 1:
        raise ValueError("Anonymous bootstrap schema differs")
    if (not isinstance(row["engagement_id"], str)
            or _ID.fullmatch(row["engagement_id"]) is None):
        raise ValueError("Anonymous bootstrap engagement ID is invalid")
    if not isinstance(row["origin"], str):
        raise ValueError("Anonymous bootstrap needs one exact origin")
    parsed = urlsplit(row["origin"])
    if (not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Anonymous bootstrap origin must be exact and query-free")
    fixture = allow_loopback_fixture and parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
    if not fixture and (parsed.scheme != "https" or parsed.port not in {None, 443}):
        raise ValueError("Anonymous bootstrap requires one exact HTTPS origin")
    origin = canonical_origin(row["origin"])
    raw_pins = row["pinned_ips"]
    if (not isinstance(raw_pins, list) or not 1 <= len(raw_pins) <= 8
            or any(not isinstance(item, str) for item in raw_pins)):
        raise ValueError("Anonymous bootstrap needs one to eight exact IP addresses")
    try:
        pins = tuple(ipaddress.ip_address(item) for item in raw_pins)
    except (TypeError, ValueError) as exc:
        raise ValueError("Anonymous bootstrap needs exact IP addresses") from exc
    if (len(set(pins)) != len(pins)
            or any(str(pin) != original for pin, original in zip(pins, raw_pins))):
        raise ValueError("Anonymous bootstrap IP pins must be unique and canonical")
    if fixture and any(not pin.is_loopback for pin in pins):
        raise ValueError("Loopback bootstrap fixtures require loopback IP pins")
    if not fixture and any(not pin.is_global for pin in pins):
        raise ValueError("Public bootstrap IP pins must be globally routable")
    starts = _date(row["starts_at"], "starts_at")
    ends = _date(row["ends_at"], "ends_at")
    if not starts < ends or ends - starts > timedelta(minutes=30):
        raise ValueError("Anonymous bootstrap window must be at most 30 minutes")
    try:
        rate = Decimal(str(row["max_requests_per_second"]))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError("Anonymous bootstrap rate is malformed") from exc
    if not rate.is_finite() or not Decimal("0") < rate <= Decimal("0.5"):
        raise ValueError("Anonymous bootstrap rate exceeds the pilot bound")
    marker = row["researcher_marker"]
    if not isinstance(marker, str) or _MARKER.fullmatch(marker) is None:
        raise ValueError("Anonymous bootstrap researcher marker is malformed")
    profile = row["program_brief"]
    if (not isinstance(profile, dict) or set(profile) != {"source_url", "sha256"}
            or not isinstance(profile["source_url"], str)
            or not profile["source_url"].startswith("https://")
            or not isinstance(profile["sha256"], str)
            or _SHA.fullmatch(profile["sha256"]) is None):
        raise ValueError("Anonymous bootstrap needs a reviewed program brief reference")
    try:
        digest = hashlib.sha256(json.dumps(
            row, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode()).hexdigest()
    except ValueError as exc:
        raise ValueError("Anonymous bootstrap contains unsupported numbers") from exc
    policy = EngagementPolicy(
        engagement_id=row["engagement_id"], allowed_origins=(origin,),
        allowed_personas=("anonymous",), allowed_actions=("read",),
        allowed_methods=("GET",),
        required_request_headers=(("X-Bug-Bounty", marker),),
        allowed_ip_networks=tuple(f"{pin}/{pin.max_prefixlen}" for pin in pins),
        starts_at=starts, ends_at=ends, max_requests=1,
        max_model_cost_usd=0.0, max_concurrency=1, allow_mutations=False,
        artifact_retention_days=7, max_requests_per_second=float(rate),
        max_request_burst=1, max_tickets=1, max_ticket_depth=1,
        engagement_contract_sha256=digest,
    )
    return BootstrapConfig(
        policy, origin, tuple(str(pin) for pin in pins),
        profile["source_url"], profile["sha256"], digest,
    )


def review_bootstrap(config: BootstrapConfig, profile_path: str | Path) -> BootstrapReview:
    if type(config) is not BootstrapConfig:
        raise BriefGateDenied("Anonymous bootstrap config is required")
    profile = load_trusted_skinclub_profile(profile_path)
    if (config.profile_source_url != profile.source_url
            or config.profile_sha256 != profile.sha256
            or profile.select_exact_origins(config.policy.allowed_origins)
                != config.policy.allowed_origins):
        raise BriefGateDenied("Anonymous bootstrap differs from code-pinned program scope")
    profile.check_researcher_header(
        dict(config.policy.required_request_headers), "CobaltStrike7",
    )
    profile.check_pilot_bounds(
        actions=config.policy.allowed_actions, methods=config.policy.allowed_methods,
        max_requests=1, requests_per_second=Decimal(str(config.policy.max_requests_per_second)),
        burst=1, concurrency=1, model_cost_usd=Decimal("0"), allow_mutations=False,
    )
    if config.policy.allowed_ip_networks != tuple(
        f"{pin}/{ipaddress.ip_address(pin).max_prefixlen}" for pin in config.pinned_ips
    ):
        raise BriefGateDenied("Anonymous bootstrap IP pins are not exact")
    return BootstrapReview(config.config_sha256, profile.sha256, _ISSUER)


def _check_review(config: BootstrapConfig, review: BootstrapReview | None) -> None:
    if (type(review) is not BootstrapReview or review._issuer is not _ISSUER
            or review.config_sha256 != config.config_sha256
            or review.profile_sha256 != config.profile_sha256):
        raise BriefGateDenied("Matching controller-issued anonymous bootstrap review is required")


def admit_bootstrap(config: BootstrapConfig, store: PostgresStore,
                    *, review: BootstrapReview | None) -> None:
    _check_review(config, review)
    if type(store) is not PostgresStore or store.engagement_id != config.policy.engagement_id:
        raise ValueError("Anonymous bootstrap store differs from reviewed engagement")
    store.admit_engagement(config.policy)


async def run_prepared_bootstrap(
    config: BootstrapConfig, store: PostgresStore,
    worker: DockerComposeRpcLeaseWorker, *, review: BootstrapReview | None, owner: str,
) -> RunSummary:
    _check_review(config, review)
    if (type(store) is not PostgresStore or type(worker) is not DockerComposeRpcLeaseWorker
            or worker.store is not store or worker.plan is not None
            or worker.authority.policy != config.policy):
        raise IsolationUnavailable("Anonymous bootstrap needs the exact isolated controller")
    if not isinstance(owner, str) or not 1 <= len(owner) <= 64:
        raise ValueError("Anonymous bootstrap owner is invalid")
    PolicyEnforcer(config.policy).check_window()
    seed = config.seed
    if worker.modes.mode_for(seed.id) != "anonymous_bootstrap":
        raise IsolationUnavailable("Anonymous seed lacks the isolated bootstrap handler")
    await asyncio.to_thread(worker.boundary.verify, rpc_worker=True)
    admit_bootstrap(config, store, review=review)
    store.admit_ticket(seed)
    remaining = (config.policy.ends_at - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise IsolationUnavailable("Anonymous bootstrap window ended before launch")
    return await run_isolated_coordinator(
        store, worker, owner=owner, max_workers=1, max_spend_usd=Decimal("0"),
        max_processed_tickets=1, deadline_seconds=min(remaining, 900.0),
    )
