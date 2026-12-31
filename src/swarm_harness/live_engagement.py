"""Explicit first-pilot engagement admission for the isolated RPC runtime.

Loading and admitting a configuration never contacts the target or reads a
credential value. The only supported live worker path is a caller-supplied,
digest-pinned ``DockerComposeRpcLeaseWorker`` with a controller-owned relay.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from types import MappingProxyType
from typing import Awaitable, Callable, Mapping
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from .auth_discovery import AuthPlan, DiscoveryBlocked, _safe_link, discovery_seed
from .autonomous_html import AutonomousHtmlRouteController
from .authz_assessment import ProtectedAccessExpectation
from .contracts import EngagementPolicy
from .coordination import (
    FailureDisposition, Lease, RunState, RunSummary, WorkerResult, WorkerVerdict,
)
from .form_login import FormLoginRecipe
from .html_discovery import html_seed
from .isolated_coordination import (
    DockerComposeRpcLeaseWorker, IsolationUnavailable, run_isolated_coordinator,
)
from .isolated_verifier_controller import IsolatedObservedReadVerifier
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .program_brief import (
    BriefGateDenied, ProgramProfile, load_trusted_skinclub_profile,
)
from .storage import PostgresStore, StoredTicket
from .reactive_reads import ReactiveObservedReadPlanner
from .verifier_followup import FollowupState, VerifierFollowupController


_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{2,63}\Z")
_ENGAGEMENT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_PILOT_METHODS = frozenset({"GET", "POST"})
_REVIEW_ISSUER = object()
_RESEARCHER_MARKER = "CobaltStrike7"
_POLICY_REQUIRED = frozenset({
    "engagement_id", "allowed_origins", "allowed_personas", "allowed_actions",
    "allowed_methods", "allowed_ip_networks", "starts_at", "ends_at",
    "required_request_headers",
    "max_requests", "max_model_cost_usd", "max_concurrency",
    "max_requests_per_second", "max_request_burst", "allow_mutations",
    "artifact_retention_days", "max_tickets", "max_ticket_depth",
})


class LiveConfigError(ValueError):
    """The proposed pilot would lack an explicit, enforceable contract."""


def _object(value: object, name: str, *, required: set[str] | frozenset[str],
            allowed: set[str] | frozenset[str] | None = None) -> dict:
    if not isinstance(value, dict):
        raise LiveConfigError(f"{name} must be an object")
    actual = set(value)
    if not required.issubset(actual) or actual - (allowed or required):
        raise LiveConfigError(f"{name} has missing or unsupported fields")
    return value


def _strings(value: object, name: str, *, minimum: int = 0) -> tuple[str, ...]:
    if (not isinstance(value, list) or len(value) < minimum
            or any(not isinstance(item, str) or not item for item in value)
            or len(set(value)) != len(value)):
        raise LiveConfigError(f"{name} must be a non-duplicated string list")
    return tuple(value)


def _number(value: object, name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise LiveConfigError(f"{name} must be a number")
    return float(value)


def _integer(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise LiveConfigError(f"{name} must be an integer")
    return value


def _date(value: object, name: str) -> datetime:
    if not isinstance(value, str):
        raise LiveConfigError(f"{name} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LiveConfigError(f"{name} is not an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise LiveConfigError(f"{name} requires a timezone offset")
    return parsed


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise LiveConfigError("Duplicate JSON configuration key")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class PersonaCredentialRef:
    tenant: str
    password_env: str


@dataclass(frozen=True, slots=True)
class ProgramBriefRef:
    source_url: str
    sha256: str


@dataclass(frozen=True, slots=True)
class HtmlSeedRef:
    persona: str
    url: str


@dataclass(frozen=True, slots=True)
class ObservedJsonReadRef:
    """Explicit owner-only private-export pilot; no schema is inferred."""

    owner_persona: str
    attacker_persona: str
    access_contract: ProtectedAccessExpectation
    max_reads: int = 2


@dataclass(frozen=True, slots=True)
class LiveEngagementReview:
    """Controller-issued admission proof bound to one exact configuration."""

    config_sha256: str
    profile_sha256: str
    _issuer: object = field(repr=False)


@dataclass(frozen=True, slots=True)
class LiveEngagementConfig:
    policy: EngagementPolicy
    auth_mode: str
    login_url: str
    identity_url: str
    personas: Mapping[str, PersonaCredentialRef]
    form_recipe: FormLoginRecipe | None
    config_sha256: str
    program_brief: ProgramBriefRef
    cleanup_rule: str = "no_persistent_test_changes"
    html_seeds: tuple[HtmlSeedRef, ...] = ()
    html_followup_prefixes: tuple[str, ...] = ()
    observed_json_read: ObservedJsonReadRef | None = None

    def __post_init__(self) -> None:
        if (self.policy.engagement_contract_sha256 != self.config_sha256
                or self.policy.starts_at is None or self.policy.ends_at is None
                or set(self.policy.allowed_methods) != _PILOT_METHODS
                or set(self.policy.allowed_actions) != {"authenticate", "read"}
                or self.policy.allow_mutations
                or self.policy.authentication_urls != (self.login_url,)
                or self.cleanup_rule != "no_persistent_test_changes"
                or not isinstance(self.program_brief, ProgramBriefRef)
                or self.auth_mode not in {"bearer_json", "cookie_form"}
                or (self.auth_mode == "cookie_form") != (self.form_recipe is not None)
                or set(self.personas) != (
                    set(self.policy.allowed_personas)
                    - ({"unauthenticated"} if self.observed_json_read is not None else set())
                )
                or any(not isinstance(ref, PersonaCredentialRef)
                       or not isinstance(ref.password_env, str)
                       or _ENV_NAME.fullmatch(ref.password_env) is None
                       for ref in self.personas.values())):
            raise LiveConfigError("Live engagement contract is incomplete or internally inconsistent")
        if (not isinstance(self.html_seeds, tuple) or len(self.html_seeds) > 4
                or (self.html_seeds and self.auth_mode not in {"bearer_json", "cookie_form"})
                or any(type(seed) is not HtmlSeedRef
                       or seed.persona not in self.policy.allowed_personas
                       or not isinstance(seed.url, str)
                       for seed in self.html_seeds)
                or len({(seed.persona, seed.url) for seed in self.html_seeds}) != len(self.html_seeds)
                or (self.html_seeds and (
                    self.policy.max_tickets < len(self.policy.allowed_personas) + len(self.html_seeds) + 1
                    or self.policy.max_requests < (
                        (3 if self.form_recipe and self.form_recipe.preflight_url else 2)
                        * len(self.policy.allowed_personas)
                        + (8 if self.form_recipe and self.form_recipe.preflight_url else 6)
                        * len(self.html_seeds) + 4
                    )))):
            raise LiveConfigError("HTML seeds need distinct authenticated routes and reserved run capacity")
        if ((self.html_seeds and not self.html_followup_prefixes)
                or (not self.html_seeds and self.html_followup_prefixes)
                or not isinstance(self.html_followup_prefixes, tuple)
                or len(self.html_followup_prefixes) > 4
                or any(not isinstance(prefix, str)
                       or re.fullmatch(r"(?:/[A-Za-z0-9_-]+)+/", prefix) is None
                       or len(prefix) > 80 for prefix in self.html_followup_prefixes)
                or len(set(self.html_followup_prefixes)) != len(self.html_followup_prefixes)):
            raise LiveConfigError("HTML follow-up needs narrow explicit path prefixes")
        read = self.observed_json_read
        if read is not None and (
            type(read) is not ObservedJsonReadRef
            or self.auth_mode != "bearer_json"
            or "unauthenticated" not in self.policy.allowed_personas
            or read.owner_persona not in self.personas
            or read.attacker_persona not in self.personas
            or read.owner_persona == read.attacker_persona
            or self.personas[read.owner_persona].tenant
                == self.personas[read.attacker_persona].tenant
            or type(read.access_contract) is not ProtectedAccessExpectation
            or not 1 <= read.max_reads <= 4
            or self.policy.max_tickets < len(self.personas) + len(self.html_seeds) + 2
            or self.policy.max_requests < 2 * len(self.personas) + 26
        ):
            raise LiveConfigError(
                "Observed JSON read requires distinct Bearer personas, an explicit "
                "owner-only private-export contract, and proof capacity"
            )
        enforcer = PolicyEnforcer(self.policy)
        for prefix in self.html_followup_prefixes:
            try:
                enforcer.check_url(self.policy.allowed_origins[0] + prefix)
            except PolicyBlocked as exc:
                raise LiveConfigError("HTML follow-up prefix is excluded or outside scope") from exc
        for seed in self.html_seeds:
            try:
                if (_safe_link(self.identity_url, seed.url, enforcer) != seed.url
                        or seed.url in {self.login_url, self.identity_url}):
                    raise LiveConfigError("HTML seed must be an exact query-free route")
            except (DiscoveryBlocked, PolicyBlocked, ValueError) as exc:
                raise LiveConfigError("HTML seed is outside the exact read-only route contract") from exc
        object.__setattr__(self, "personas", MappingProxyType(dict(self.personas)))

    def auth_plan(self, environ: Mapping[str, str] | None = None) -> AuthPlan:
        """Resolve named secrets only in controller memory immediately before a run."""

        source = os.environ if environ is None else environ
        passwords: dict[str, str] = {}
        for persona, ref in self.personas.items():
            secret = source.get(ref.password_env)
            if not isinstance(secret, str) or not secret:
                raise LiveConfigError(f"Credential reference is unset for persona {persona}")
            passwords[persona] = secret
        return AuthPlan(
            self.login_url, self.identity_url,
            {persona: ref.tenant for persona, ref in self.personas.items()},
            lambda persona: passwords[persona], mode=self.auth_mode,
            form_recipe=self.form_recipe,
        )

    def seed_tickets(self, plan: AuthPlan) -> tuple[StoredTicket, ...]:
        """Stable IDs make controller restarts idempotent and auditable."""

        if (plan.login_url != self.login_url or plan.identity_url != self.identity_url
                or plan.mode != self.auth_mode or plan.form_recipe != self.form_recipe
                or dict(plan.tenant_by_persona) != {
                    persona: ref.tenant for persona, ref in self.personas.items()
                }):
            raise LiveConfigError("Auth plan differs from the admitted configuration")
        seeds: list[StoredTicket] = []
        for persona in sorted(self.personas):
            original = discovery_seed(self.policy, plan, persona)
            stable = str(uuid5(
                NAMESPACE_URL,
                f"swarm-live-seed-v1:{self.policy.engagement_id}:{persona}:{self.identity_url}",
            ))
            mission = replace(original.mission, ticket_id=stable, idempotency_key=stable)
            seeds.append(replace(original, mission=mission))
        return tuple(seeds)

    def html_seed_tickets(self, plan: AuthPlan) -> tuple[StoredTicket, ...]:
        """Only exact operator-supplied authenticated routes enter HTML capture mode."""

        if self.html_seeds and (
            plan.mode != self.auth_mode or plan.form_recipe != self.form_recipe
        ):
            raise LiveConfigError("Isolated HTML capture requires the reviewed auth recipe")
        return tuple(html_seed(self.policy, plan, seed.persona, seed.url)
                     for seed in self.html_seeds)


def load_live_config(path: str | Path) -> LiveEngagementConfig:
    """Parse one strict, secret-free first-pilot JSON file without network I/O."""

    raw = Path(path).read_bytes()
    if not 1 <= len(raw) <= 64 * 1024:
        raise LiveConfigError("Configuration exceeds the 64 KiB limit")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LiveConfigError("Configuration is not bounded UTF-8 JSON") from exc
    top = _object(document, "configuration", required={
        "version", "policy", "authentication", "cleanup", "program_brief",
    }, allowed={
        "version", "policy", "authentication", "cleanup", "program_brief",
        "html_discovery", "observed_json_read",
    })
    if type(top["version"]) is not int or top["version"] != 1:
        raise LiveConfigError("Unsupported live configuration version")
    try:
        config_digest = hashlib.sha256(json.dumps(
            document, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")).hexdigest()
    except ValueError as exc:
        raise LiveConfigError("Configuration contains an unsupported number") from exc
    brief = _object(top["program_brief"], "program_brief",
                    required={"source_url", "sha256"})
    if (not isinstance(brief["source_url"], str)
            or urlsplit(brief["source_url"]).scheme != "https"
            or not urlsplit(brief["source_url"]).hostname
            or not isinstance(brief["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", brief["sha256"]) is None):
        raise LiveConfigError("Program brief needs an HTTPS source URL and local profile SHA-256")
    brief_ref = ProgramBriefRef(brief["source_url"], brief["sha256"])
    policy_data = _object(top["policy"], "policy", required=_POLICY_REQUIRED,
                          allowed=_POLICY_REQUIRED | {"excluded_path_prefixes"})
    engagement_id = policy_data["engagement_id"]
    if not isinstance(engagement_id, str) or _ENGAGEMENT_ID.fullmatch(engagement_id) is None:
        raise LiveConfigError("Engagement ID is invalid")
    origins = _strings(policy_data["allowed_origins"], "allowed_origins", minimum=1)
    if len(origins) != 1:
        raise LiveConfigError("The first pilot supports one exact origin")
    origin = origins[0]
    try:
        parsed = urlsplit(origin)
        canonical = canonical_origin(origin)
    except (ValueError, PolicyBlocked) as exc:
        raise LiveConfigError("Allowed origin is invalid") from exc
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise LiveConfigError("Allowed origin cannot contain a path or query")
    if parsed.scheme != "https":
        try:
            loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise LiveConfigError("Non-loopback pilot origins require HTTPS")
    personas = _strings(policy_data["allowed_personas"], "allowed_personas", minimum=2)
    if len(personas) > 8:
        raise LiveConfigError("The first pilot supports at most eight personas")
    actions = _strings(policy_data["allowed_actions"], "allowed_actions", minimum=2)
    if set(actions) != {"authenticate", "read"}:
        raise LiveConfigError("The first pilot admits only authenticate and read actions")
    methods = _strings(policy_data["allowed_methods"], "allowed_methods", minimum=2)
    if set(methods) != _PILOT_METHODS:
        raise LiveConfigError("The first pilot admits only GET and login POST")
    networks = _strings(policy_data["allowed_ip_networks"], "allowed_ip_networks", minimum=1)
    try:
        parsed_networks = tuple(ipaddress.ip_network(item, strict=False) for item in networks)
    except ValueError as exc:
        raise LiveConfigError("Allowed IP network is invalid") from exc
    if any(network.prefixlen == 0 for network in parsed_networks):
        raise LiveConfigError("A default-route IP allowlist is not a bounded pilot")
    raw_headers = _object(
        policy_data["required_request_headers"], "required_request_headers",
        required=set(), allowed={"X-Bug-Bounty"},
    )
    if any(not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value) is None
           for value in raw_headers.values()):
        raise LiveConfigError("Program request marker is invalid")
    required_headers = tuple(sorted(raw_headers.items()))
    exclusions = _strings(policy_data.get("excluded_path_prefixes", []),
                          "excluded_path_prefixes")
    if any(not item.startswith("/") or any(token in item for token in ("%", "\\", "//", "?", "#"))
           for item in exclusions):
        raise LiveConfigError("Excluded paths must start at the origin root")
    if policy_data["allow_mutations"] is not False:
        raise LiveConfigError("Read-only pilot must set allow_mutations=false")
    starts = _date(policy_data["starts_at"], "starts_at")
    ends = _date(policy_data["ends_at"], "ends_at")
    if ends - starts > timedelta(hours=24):
        raise LiveConfigError("First-pilot testing window exceeds 24 hours")
    request_cap = _integer(policy_data["max_requests"], "max_requests")
    concurrency = _integer(policy_data["max_concurrency"], "max_concurrency")
    burst = _integer(policy_data["max_request_burst"], "max_request_burst")
    ticket_cap = _integer(policy_data["max_tickets"], "max_tickets")
    depth = _integer(policy_data["max_ticket_depth"], "max_ticket_depth")
    retention = _integer(policy_data["artifact_retention_days"], "artifact_retention_days")
    rate = _number(policy_data["max_requests_per_second"], "max_requests_per_second")
    spend = _number(policy_data["max_model_cost_usd"], "max_model_cost_usd")
    if (not 1 <= request_cap <= 1000 or not 1 <= concurrency <= 4
            or not 1 <= burst <= min(20, request_cap) or not 0 < rate <= 10
            or not 1 <= ticket_cap <= 1000 or not 1 <= depth <= 16
            or not 1 <= retention <= 30 or not 0 <= spend <= 25):
        raise LiveConfigError("First-pilot budget exceeds a bounded limit")
    auth = _object(top["authentication"], "authentication", required={
        "mode", "login_url", "identity_url", "personas",
    }, allowed={"mode", "login_url", "identity_url", "personas", "form_recipe"})
    if not isinstance(auth["login_url"], str) or not isinstance(auth["identity_url"], str):
        raise LiveConfigError("Authentication URLs must be strings")
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=(canonical,), allowed_personas=personas,
        allowed_actions=actions, allowed_methods=methods,
        required_request_headers=required_headers,
        authentication_urls=(auth["login_url"],),
        engagement_contract_sha256=config_digest,
        excluded_path_prefixes=exclusions, allowed_ip_networks=networks,
        starts_at=starts, ends_at=ends, max_requests=request_cap,
        max_model_cost_usd=spend, max_concurrency=concurrency,
        allow_mutations=False, artifact_retention_days=retention,
        max_requests_per_second=rate, max_request_burst=burst,
        max_tickets=ticket_cap, max_ticket_depth=depth,
    )
    if not isinstance(auth["mode"], str) or auth["mode"] not in {"bearer_json", "cookie_form"}:
        raise LiveConfigError("Only explicit Bearer or form login is isolated for the first pilot")
    enforcer = PolicyEnforcer(policy)
    for url in (auth["login_url"], auth["identity_url"]):
        try:
            if urlsplit(url).query:
                raise LiveConfigError("Authentication URLs cannot carry query credentials")
            if canonical_origin(url) != canonical:
                raise LiveConfigError("Authentication URL is outside the one pilot origin")
            enforcer.check_url(url)
        except PolicyBlocked as exc:
            raise LiveConfigError("Authentication URL is outside pilot scope") from exc
    raw_personas = _object(auth["personas"], "authentication personas",
                           required=set(personas) - {"unauthenticated"})
    refs: dict[str, PersonaCredentialRef] = {}
    for persona, row in raw_personas.items():
        value = _object(row, f"persona {persona}", required={"tenant", "password_env"})
        tenant, env_name = value["tenant"], value["password_env"]
        if (not isinstance(tenant, str) or not tenant
                or not isinstance(env_name, str) or _ENV_NAME.fullmatch(env_name) is None):
            raise LiveConfigError("Persona tenant or credential reference is invalid")
        refs[persona] = PersonaCredentialRef(tenant, env_name)
    recipe = None
    if auth["mode"] == "cookie_form":
        raw_recipe = _object(auth.get("form_recipe"), "form_recipe", required={
            "username_field", "password_field", "session_cookie_name",
        }, allowed={item.name for item in fields(FormLoginRecipe)})
        recipe = FormLoginRecipe(**raw_recipe)
        if recipe.preflight_url is not None:
            try:
                if urlsplit(recipe.preflight_url).query:
                    raise LiveConfigError("Form preflight cannot carry query credentials")
                if canonical_origin(recipe.preflight_url) != canonical:
                    raise LiveConfigError("Form preflight is outside the pilot origin")
                enforcer.check_url(recipe.preflight_url)
            except PolicyBlocked as exc:
                raise LiveConfigError("Form preflight is outside pilot scope") from exc
    elif "form_recipe" in auth:
        raise LiveConfigError("Bearer login cannot carry a form recipe")
    cleanup = _object(top["cleanup"], "cleanup", required={"persistent_effects"})
    if cleanup["persistent_effects"] != "forbidden":
        raise LiveConfigError("First-pilot cleanup contract forbids persistent test effects")
    html_seeds: tuple[HtmlSeedRef, ...] = ()
    html_followup_prefixes: tuple[str, ...] = ()
    if "html_discovery" in top:
        html = _object(top["html_discovery"], "html_discovery",
                       required={"seeds", "allowed_followup_prefixes"})
        rows = html["seeds"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 4:
            raise LiveConfigError("HTML discovery needs one to four explicit seeds")
        html_seeds = tuple(
            HtmlSeedRef(**_object(row, "HTML seed", required={"persona", "url"}))
            for row in rows
        )
        html_followup_prefixes = _strings(
            html["allowed_followup_prefixes"], "allowed_followup_prefixes", minimum=1,
        )
    observed_json_read = None
    if "observed_json_read" in top:
        read = _object(top["observed_json_read"], "observed_json_read", required={
            "owner_persona", "attacker_persona", "authorization_source",
            "href_relation", "resource_kind", "access_rule", "max_reads",
        })
        if (not all(isinstance(read[key], str) for key in (
            "owner_persona", "attacker_persona", "authorization_source",
            "href_relation", "resource_kind", "access_rule",
        )) or any(ord(char) < 32 or ord(char) == 127
                  for char in read["authorization_source"])):
            raise LiveConfigError("Observed JSON read contract must be printable text")
        try:
            access_contract = ProtectedAccessExpectation(
                source=read["authorization_source"],
                href_relation=read["href_relation"],
                resource_kind=read["resource_kind"],
                access_rule=read["access_rule"],
            )
        except ValueError as exc:
            raise LiveConfigError("Only the owner-only private-export proof schema is supported") from exc
        observed_json_read = ObservedJsonReadRef(
            read["owner_persona"], read["attacker_persona"],
            access_contract, _integer(read["max_reads"], "max_reads"),
        )
    return LiveEngagementConfig(
        policy, auth["mode"], auth["login_url"], auth["identity_url"],
        refs, recipe, config_digest, brief_ref,
        html_seeds=html_seeds, html_followup_prefixes=html_followup_prefixes,
        observed_json_read=observed_json_read,
    )


def review_live_engagement(
    config: LiveEngagementConfig, profile_path: str | Path,
) -> LiveEngagementReview:
    """Check a code-pinned, independently reviewed program profile without I/O to the target."""

    if not isinstance(config, LiveEngagementConfig):
        raise LiveConfigError("Live engagement configuration is required")
    profile: ProgramProfile = load_trusted_skinclub_profile(profile_path)
    if (config.program_brief.source_url != profile.source_url
            or config.program_brief.sha256 != profile.sha256):
        raise BriefGateDenied("engagement brief reference differs from code-pinned review")
    if profile.select_exact_origins(config.policy.allowed_origins) != config.policy.allowed_origins:
        raise BriefGateDenied("engagement origin is not an exact reviewed origin")
    profile.check_researcher_header(
        dict(config.policy.required_request_headers), _RESEARCHER_MARKER,
    )
    profile.check_pilot_bounds(
        actions=config.policy.allowed_actions,
        methods=config.policy.allowed_methods,
        max_requests=config.policy.max_requests,
        requests_per_second=Decimal(str(config.policy.max_requests_per_second)),
        burst=config.policy.max_request_burst,
        concurrency=config.policy.max_concurrency,
        model_cost_usd=Decimal(str(config.policy.max_model_cost_usd)),
        allow_mutations=config.policy.allow_mutations,
    )
    for network in config.policy.allowed_ip_networks:
        parsed = ipaddress.ip_network(network, strict=False)
        if parsed.prefixlen != parsed.max_prefixlen:
            raise BriefGateDenied("live IP allowlist must use exact /32 or /128 addresses")
    credential_refs = tuple(ref.password_env for ref in config.personas.values())
    if (not credential_refs or any(not ref for ref in credential_refs)
            or len(set(credential_refs)) != len(credential_refs)):
        raise BriefGateDenied("each persona needs a distinct credential reference")
    return LiveEngagementReview(config.config_sha256, profile.sha256, _REVIEW_ISSUER)


def _check_review(config: LiveEngagementConfig, review: LiveEngagementReview | None) -> None:
    if (not isinstance(review, LiveEngagementReview)
            or review._issuer is not _REVIEW_ISSUER
            or review.config_sha256 != config.config_sha256
            or review.profile_sha256 != config.program_brief.sha256):
        raise BriefGateDenied("a matching controller-issued program review is required")


def admit_live_engagement(
    config: LiveEngagementConfig, store: PostgresStore, *,
    review: LiveEngagementReview | None = None,
) -> tuple[bool, str, str]:
    """Persist immutable policy only; never inspect credentials or contact target."""

    _check_review(config, review)
    if type(store) is not PostgresStore or store.engagement_id != config.policy.engagement_id:
        raise LiveConfigError("Engagement store does not match the configuration")
    created = store.admit_engagement(config.policy)
    version, digest = store.policy_identity()
    return created, version, digest


async def run_prepared_engagement(
    config: LiveEngagementConfig, store: PostgresStore,
    plan: AuthPlan, worker: DockerComposeRpcLeaseWorker, *, owner: str,
    review: LiveEngagementReview | None = None,
    on_committed_result: Callable[[Lease, WorkerResult], Awaitable[None]] | None = None,
    on_committed_failure: Callable[[Lease, FailureDisposition], Awaitable[None]] | None = None,
    credential_environ: Mapping[str, str] | None = None,
) -> RunSummary:
    """Execute only through a caller-provisioned, attested isolated runtime."""

    _check_review(config, review)
    if (type(store) is not PostgresStore or type(worker) is not DockerComposeRpcLeaseWorker
            or worker.store is not store or worker.plan is not plan
            or worker.authority.policy != config.policy):
        raise IsolationUnavailable("Live run requires the exact isolated controller authority")
    if (worker.authority.relay_journal is None
            or worker.authority.proxy.digest_journal is not worker.authority.relay_journal):
        raise IsolationUnavailable("Reviewed live run requires relay-byte attestation")
    if worker.authority.observed_read_verifier_floor != (
        10 if config.observed_json_read is not None else 0
    ):
        raise IsolationUnavailable(
            "Reviewed live run requires the exact observed-read proof allowance"
        )
    if not isinstance(owner, str) or not 1 <= len(owner) <= 64:
        raise LiveConfigError("Run owner must be a bounded controller identity")
    PolicyEnforcer(config.policy).check_window()
    # A controller-owned generated credential vault can supply a private
    # mapping without exporting its secrets to the process or Docker CLI
    # environment. The CLI's existing named-environment path remains valid.
    expected_plan = config.auth_plan(credential_environ)
    try:
        if any(plan.password_for_persona(persona)
               != expected_plan.password_for_persona(persona)
               for persona in config.personas):
            raise LiveConfigError("Runtime credential references differ from the configuration")
    except KeyError as exc:
        raise LiveConfigError("Runtime persona credential is unavailable") from exc
    seeds = config.seed_tickets(plan)
    html_seeds = config.html_seed_tickets(plan)
    if (html_seeds or config.observed_json_read) and store.artifact_reader is None:
        raise IsolationUnavailable("Evidence-derived decisions require a controller artifact reader")
    if config.observed_json_read is not None and (
        plan.mode != "bearer_json"
        or worker.authority.artifacts.get != store.artifact_reader
    ):
        raise IsolationUnavailable("Observed read requires one controller-owned Bearer artifact source")
    for seed in seeds:
        if worker.modes.mode_for(seed.id) != "authenticated_discovery":
            raise IsolationUnavailable("A discovery seed lacks its admitted isolated handler")
    for seed in html_seeds:
        if worker.modes.mode_for(seed.id) != "html_resource_capture":
            raise IsolationUnavailable("An HTML seed lacks its admitted isolated handler")
    # Preflight the digest-pinned image and relay topology before admitting
    # any work. The coordinator repeats this check before the first lease.
    await asyncio.to_thread(worker.boundary.verify, rpc_worker=True)
    admit_live_engagement(config, store, review=review)
    for seed in (*seeds, *html_seeds):
        store.admit_ticket(seed)
    # Discovery child modes are reconstructed before the read planner scans
    # ticket IDs. A candidate/verifier ticket is deliberately not a discovery
    # source even if it is present in the same engagement after restart.
    worker.modes.recover_from_store(store)
    try:
        controller = (AutonomousHtmlRouteController(
            store, store.artifact_reader, config.policy, plan, html_seeds,
            allowed_path_prefixes=config.html_followup_prefixes,
        ) if html_seeds else None)
    except (ValueError, PolicyBlocked, DiscoveryBlocked) as exc:
        raise IsolationUnavailable("HTML route registry cannot recover its durable sources") from exc
    if controller is not None:
        # A previous process may have died after committing WORKER_RESULT but
        # before its post-commit callback admitted the next exact read.
        await controller.reconcile()

    planner = None
    if config.observed_json_read is not None:
        read = config.observed_json_read

        def planner_mode(ticket_id: str) -> str:
            try:
                return worker.modes.mode_for(ticket_id)
            except IsolationUnavailable:
                # The planner joins only recovered discovery captures. The
                # coordinator still rejects an unknown READY ticket before a
                # lease; this fallback gives no worker authority.
                return "other"

        try:
            planner = ReactiveObservedReadPlanner(
                store, config.policy, plan, worker.authority.artifacts.get,
                owner_persona=read.owner_persona,
                owner_tenant=config.personas[read.owner_persona].tenant,
                attacker_persona=read.attacker_persona,
                attacker_tenant=config.personas[read.attacker_persona].tenant,
                mode_for=planner_mode, register_read=worker.modes.admit_read,
                max_reads=read.max_reads,
                verifier_budget_floor=10,
            )
            await planner.reconcile()
        except (ValueError, PolicyBlocked, DiscoveryBlocked) as exc:
            raise IsolationUnavailable(
                "Observed read planner cannot recover its accepted sources"
            ) from exc

    async def verify_selected_candidates() -> tuple[FollowupState, ...]:
        if planner is None or config.observed_json_read is None or not planner.selected:
            return ()
        access = config.observed_json_read.access_contract
        artifacts = worker.authority.artifacts
        verifier = IsolatedObservedReadVerifier(
            config.policy, plan, planner.selected, store, artifacts,
            lambda digest: str(artifacts.objects / digest), access, worker,
        )
        outcomes = await VerifierFollowupController(
            store, (verifier.registration(),), lease_seconds=90,
        ).run_ready(limit=config.observed_json_read.max_reads)
        return tuple(outcome.state for outcome in outcomes)

    # A previous process may have committed a candidate and crashed before
    # the verifier callback. Recover that proof before the ordinary coordinator
    # sees a READY verifier ticket it is not allowed to execute.
    pre_verification = await verify_selected_candidates()

    async def committed_result(lease: Lease, result: WorkerResult) -> None:
        if on_committed_result is not None:
            await on_committed_result(lease, result)
        mode = worker.modes.mode_for(lease.ticket.id)
        if (planner is not None and mode == "observed_read"
                and result.verdict is WorkerVerdict.CANDIDATE):
            # Proof takes priority over more discovery. Otherwise a run can
            # consume the verifier's allowance while unrelated tickets drain.
            await verify_selected_candidates()
        if controller is not None:
            if lease.ticket.id in controller.registered:
                await controller.on_committed_result(lease, result)
            else:
                await controller.on_peer_progress()
        if planner is not None:
            if mode in {
                "authenticated_discovery", "observed_read",
            }:
                await planner.on_committed_result(lease, result)
            else:
                await planner.on_peer_progress()

    async def committed_failure(lease: Lease, disposition: FailureDisposition) -> None:
        if on_committed_failure is not None:
            await on_committed_failure(lease, disposition)
        if controller is not None:
            if lease.ticket.id in controller.registered:
                await controller.on_committed_failure(lease, disposition)
            else:
                await controller.on_peer_progress()
        if planner is not None:
            if disposition is FailureDisposition.INCOMPLETE:
                await planner.on_committed_failure(lease, disposition)
            else:
                await planner.on_peer_progress()

    remaining = (config.policy.ends_at - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise IsolationUnavailable("Engagement window ended before the worker launch")
    summary = await run_isolated_coordinator(
        store, worker, owner=owner, max_workers=config.policy.max_concurrency,
        max_spend_usd=Decimal(str(config.policy.max_model_cost_usd)),
        max_processed_tickets=config.policy.max_tickets,
        deadline_seconds=min(remaining, 3600.0),
        on_committed_result=committed_result if controller or planner or on_committed_result else None,
        on_committed_failure=committed_failure if controller or planner or on_committed_failure else None,
    )
    post_verification = await verify_selected_candidates()
    pending = (await asyncio.to_thread(
        store.list_candidates_ready_for_verification, limit=9,
    ) if planner is not None else ())
    if (pending or any(state not in {FollowupState.VERIFIED, FollowupState.REJECTED}
                       for state in (*pre_verification, *post_verification))):
        return replace(
            summary, state=RunState.INCOMPLETE,
            reason="one or more isolated proof candidates remained unverified",
        )
    return summary
