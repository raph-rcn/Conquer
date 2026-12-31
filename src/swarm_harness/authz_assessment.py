"""Conservative cross-persona JSON read assessment for discovered object links.

This is one technique handler, not a generic BOLA oracle. It requires an
authoritative owner export, a fresh peer identity and own-object baseline,
and independent wrong-object/protected-route controls. A candidate remains
unverified until a separate verifier repeats the effect from clean sessions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
import json
from typing import Protocol


class Exchange(Protocol):
    method: str
    url: str
    status: int
    response_body: bytes


class ReadOutcome(StrEnum):
    CANDIDATE = "CANDIDATE"
    CLEAN = "CLEAN"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True, slots=True)
class ProtectedAccessExpectation:
    """Explicit authorized-test claim about a protected resource family.

    The operator must supply this from an engagement contract or application
    owner. It is not inferred from response codes, link names, or target truth.
    """

    source: str
    href_relation: str = "export_href"
    resource_kind: str = "private_export"
    access_rule: str = "OWNER_ONLY"

    def __post_init__(self) -> None:
        if (not isinstance(self.source, str) or not self.source.strip()
                or len(self.source) > 200
                or self.href_relation != "export_href"
                or self.resource_kind != "private_export"
                or self.access_rule != "OWNER_ONLY"):
            raise ValueError("explicit owner-only private-export contract is required")

    def to_record(self) -> dict[str, str]:
        return {
            "source": self.source,
            "href_relation": self.href_relation,
            "resource_kind": self.resource_kind,
            "access_rule": self.access_rule,
        }

    @property
    def sha256(self) -> str:
        canonical = json.dumps(self.to_record(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class ReadBodySchema:
    id_key: str = "id"
    owner_key: str = "owner"
    tenant_key: str = "tenant"
    kind_key: str = "kind"
    marker_key: str = "marker"
    protected_kind: str = "private_export"
    identity_user_key: str = "user"
    identity_tenant_key: str = "tenant"

    def __post_init__(self) -> None:
        fields = (
            self.id_key, self.owner_key, self.tenant_key, self.kind_key,
            self.marker_key, self.identity_user_key, self.identity_tenant_key,
        )
        if any(not isinstance(value, str) or not value for value in fields + (self.protected_kind,)):
            raise ValueError("JSON proof schema needs named fields")
        if len(set(fields[:5])) != 5:
            raise ValueError("object proof fields must be distinct")


@dataclass(frozen=True, slots=True)
class ReadControlPlan:
    owner_persona: str
    owner_tenant: str
    owner_object_id: str
    owner_export_url: str
    owner_object_url: str
    peer_persona: str
    peer_tenant: str
    peer_object_id: str
    peer_export_url: str
    peer_identity_url: str
    wrong_object_url: str
    schema: ReadBodySchema = field(default_factory=ReadBodySchema)

    def __post_init__(self) -> None:
        values = (
            self.owner_persona, self.owner_tenant, self.owner_object_id,
            self.owner_export_url, self.owner_object_url, self.peer_persona,
            self.peer_tenant, self.peer_object_id, self.peer_export_url,
            self.peer_identity_url, self.wrong_object_url,
        )
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("read control plan has missing identity or route")
        if self.owner_persona == self.peer_persona or self.owner_tenant == self.peer_tenant:
            raise ValueError("cross-persona read needs separate owners and tenants")
        if self.owner_object_id == self.peer_object_id:
            raise ValueError("owner and peer baseline objects must differ")
        if len({self.owner_export_url, self.owner_object_url,
                self.peer_export_url, self.peer_identity_url,
                self.wrong_object_url}) != 5:
            raise ValueError("proof and control URLs must be distinct")


@dataclass(frozen=True, slots=True)
class ReadAssessment:
    outcome: ReadOutcome
    reason: str
    protected_effect: str | None = None


def _object(raw: bytes) -> dict[str, object] | None:
    if len(raw) > 1024 * 1024:
        return None
    try:
        body = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return body if isinstance(body, dict) else None


def assess_cross_persona_read(
    plan: ReadControlPlan, *, owner_export: Exchange,
    peer_identity: Exchange, peer_own_export: Exchange,
    wrong_object: Exchange, protected_object: Exchange,
    candidate: Exchange,
) -> ReadAssessment:
    """Require exact whole-value equality before emitting a candidate.

    The owner exchange must be read from an authenticated, lease-provenance
    checked artifact or independently captured by the verifier. This function
    checks raw JSON and status semantics, not storage or network policy.
    """

    incomplete = lambda reason: ReadAssessment(ReadOutcome.INCOMPLETE, reason)
    expected_routes = (
        (owner_export, plan.owner_export_url),
        (peer_identity, plan.peer_identity_url),
        (peer_own_export, plan.peer_export_url),
        (wrong_object, plan.wrong_object_url),
        (protected_object, plan.owner_object_url),
        (candidate, plan.owner_export_url),
    )
    if any(exchange.method != "GET" or exchange.url != url for exchange, url in expected_routes):
        return incomplete("captured method or exact URL differs from the admitted control plan")
    if owner_export.status != 200:
        return incomplete("owner authoritative export did not return HTTP 200")
    schema = plan.schema
    owner = _object(owner_export.response_body)
    identity = _object(peer_identity.response_body)
    own = _object(peer_own_export.response_body)
    if owner is None or identity is None or own is None:
        return incomplete("owner, peer identity or own-object JSON is unreadable")
    if (owner.get(schema.id_key), owner.get(schema.owner_key),
            owner.get(schema.tenant_key), owner.get(schema.kind_key)) != (
        plan.owner_object_id, plan.owner_persona, plan.owner_tenant, schema.protected_kind,
    ) or not isinstance(owner.get(schema.marker_key), str) or not owner[schema.marker_key]:
        return incomplete("owner export lacks exact ownership and private marker")
    if peer_identity.status != 200 or (
        identity.get(schema.identity_user_key), identity.get(schema.identity_tenant_key)
    ) != (plan.peer_persona, plan.peer_tenant):
        return incomplete("peer identity read-back disagreed")
    if peer_own_export.status != 200 or (
        own.get(schema.id_key), own.get(schema.owner_key), own.get(schema.tenant_key),
        own.get(schema.kind_key)
    ) != (plan.peer_object_id, plan.peer_persona, plan.peer_tenant, schema.protected_kind):
        return incomplete("peer own-object baseline disagreed")
    if not isinstance(own.get(schema.marker_key), str) or not own[schema.marker_key] or (
        own[schema.marker_key] == owner[schema.marker_key]
    ):
        return incomplete("peer own-object marker is absent or not distinct")
    if wrong_object.status != 404 or protected_object.status != 403:
        return incomplete("wrong-object or protected-route falsifying control disagreed")
    if candidate.status in {403, 404}:
        return ReadAssessment(ReadOutcome.CLEAN, "peer was denied the owner export")
    if candidate.status != 200:
        return incomplete("candidate response is unavailable or the peer session may have expired")
    observed = _object(candidate.response_body)
    if observed is None or observed != owner:
        return incomplete("candidate did not return the owner's exact whole private export")
    return ReadAssessment(
        ReadOutcome.CANDIDATE,
        "peer obtained the exact owner private export; independent verification required",
        protected_effect=(
            f"{plan.peer_persona} read {plan.owner_persona}'s private object "
            f"{plan.owner_object_id} across tenants"
        ),
    )
