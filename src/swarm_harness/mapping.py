"""Incremental, provenance-preserving mapping of authenticated HTTP workflows.

This module deliberately does not equate temporal order with a prerequisite or a
successful response with a state change. Callers must supply read-back artifacts
for authoritative transitions and explicitly support prerequisite claims.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4


_DIGITS = re.compile(r"^[0-9]+$")
_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PARAMETER = re.compile(r"^\{[a-zA-Z_][a-zA-Z0-9_]*\}$")


def _required(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


@dataclass(frozen=True, slots=True)
class CapturedExchange:
    """One captured request/response pair tied to an explicit identity context.

    ``evidence_hash`` is the SHA-256 of canonical raw capture bytes, computed by
    the capture layer. ``capture_id`` identifies this observation even when a
    later request has identical raw bytes. This mapper does not handle credentials or raw bodies.
    State values are accepted as observed only with separate before/after
    read-back artifact references. Ownership is a hint unless its own
    authoritative artifact is provided.
    """

    evidence_hash: str
    observed_at: datetime
    persona_id: str
    tenant_id: str
    session_id: str
    action_id: str
    method: str
    url: str
    status_code: int
    request_artifact_id: str
    response_artifact_id: str
    source: str
    route_template: str | None = None
    object_id: str | None = None
    owner_persona_id: str | None = None
    owner_tenant_id: str | None = None
    ownership_artifact_id: str | None = None
    state_before: str | None = None
    state_after: str | None = None
    state_before_artifact_id: str | None = None
    state_after_artifact_id: str | None = None
    response_body_sha256: str | None = None
    capture_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.evidence_hash):
            raise ValueError("evidence_hash must be a lowercase SHA-256 hex digest")
        try:
            if str(UUID(self.capture_id)) != self.capture_id:
                raise ValueError("capture_id must be a canonical UUID")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("capture_id must be a canonical UUID") from exc
        if self.observed_at.tzinfo is None or self.observed_at.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        for name in (
            "persona_id", "tenant_id", "session_id", "action_id", "method",
            "url", "request_artifact_id", "response_artifact_id", "source",
        ):
            _required(getattr(self, name), name)
        if self.method != self.method.upper():
            raise ValueError("method must be uppercase")
        if not isinstance(self.status_code, int) or not 100 <= self.status_code <= 599:
            raise ValueError("status_code must be a valid HTTP status")
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("url must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password:
            raise ValueError("url must not include userinfo")
        if self.route_template is not None:
            _validate_route_template(self.route_template, parsed.path or "/")
        if self.ownership_artifact_id and not (self.owner_persona_id or self.owner_tenant_id):
            raise ValueError("ownership artifact requires an owner hint")
        if self.state_before is not None or self.state_after is not None:
            if self.state_before is None or self.state_after is None:
                raise ValueError("state transition requires before and after values")
        if self.state_before_artifact_id or self.state_after_artifact_id:
            if not (self.state_before_artifact_id and self.state_after_artifact_id):
                raise ValueError("state read-back requires both artifact references")
            if self.state_before is None or self.state_after is None:
                raise ValueError("state read-back artifacts require state values")
        if self.response_body_sha256 is not None and not _SHA256.fullmatch(self.response_body_sha256):
            raise ValueError("response_body_sha256 must be a lowercase SHA-256 hex digest")


def _validate_route_template(template: str, observed_path: str) -> None:
    if not template.startswith("/") or "?" in template or "#" in template:
        raise ValueError("route_template must be an absolute URL path")
    expected = template.strip("/").split("/") if template != "/" else []
    actual = observed_path.strip("/").split("/") if observed_path != "/" else []
    if len(expected) != len(actual):
        raise ValueError("route_template does not match the observed path")
    for pattern, segment in zip(expected, actual):
        if pattern != segment and not _PARAMETER.fullmatch(pattern):
            raise ValueError("route_template does not match the observed path")


def _route_shape(exchange: CapturedExchange) -> tuple[str, str, str]:
    parsed = urlsplit(exchange.url)
    path = parsed.path or "/"
    if exchange.route_template is not None:
        return path, exchange.route_template, "declared_template"
    segments = []
    for segment in path.split("/"):
        if exchange.object_id and segment == exchange.object_id:
            segments.append("{object_id}")
        elif _UUID.fullmatch(segment):
            segments.append("{uuid}")
        elif _DIGITS.fullmatch(segment):
            segments.append("{id}")
        else:
            segments.append(segment)
    return path, "/".join(segments), "inferred_template"


@dataclass(frozen=True, slots=True)
class PrerequisiteClaim:
    persona_id: str
    tenant_id: str
    prerequisite_action_id: str
    dependent_action_id: str
    status: Literal["inferred", "supported"]
    evidence_hashes: tuple[str, ...]
    rationale: str

    def __post_init__(self) -> None:
        for name in (
            "persona_id", "tenant_id", "prerequisite_action_id",
            "dependent_action_id", "rationale",
        ):
            _required(getattr(self, name), name)
        if self.prerequisite_action_id == self.dependent_action_id:
            raise ValueError("an action cannot be its own prerequisite")
        if self.status not in {"inferred", "supported"}:
            raise ValueError("invalid prerequisite status")
        if any(not _SHA256.fullmatch(item) for item in self.evidence_hashes):
            raise ValueError("invalid evidence hash")
        if self.status == "supported" and len(set(self.evidence_hashes)) < 2:
            raise ValueError("supported prerequisite requires at least two evidence references")


class WorkflowMapper:
    """Maps observed actions without merging persona or session histories."""

    def __init__(self) -> None:
        self._captures: dict[str, CapturedExchange] = {}
        self._by_hash: dict[str, set[str]] = {}
        self._prerequisites: dict[tuple[str, str, str, str], PrerequisiteClaim] = {}

    def ingest(self, exchange: CapturedExchange) -> bool:
        """Return False for a replayed occurrence; retain identical later traffic."""
        existing = self._captures.get(exchange.capture_id)
        if existing is not None:
            if existing != exchange:
                raise ValueError("capture ID reused with different capture fields")
            return False
        self._captures[exchange.capture_id] = exchange
        self._by_hash.setdefault(exchange.evidence_hash, set()).add(exchange.capture_id)
        return True

    def add_prerequisite(self, claim: PrerequisiteClaim) -> None:
        """Record an explicit workflow claim; temporal order is never enough.

        Supported claims require referenced captures in the same persona and
        tenant. The caller still owns the quality of its baseline and control.
        """
        if claim.status == "supported":
            referenced_actions: set[str] = set()
            for evidence_hash in claim.evidence_hashes:
                matches = [
                    self._captures[capture_id]
                    for capture_id in self._by_hash.get(evidence_hash, ())
                ]
                if not matches:
                    raise ValueError("prerequisite references unknown evidence")
                same_identity = [
                    exchange for exchange in matches
                    if (exchange.persona_id, exchange.tenant_id) == (
                        claim.persona_id, claim.tenant_id
                    )
                ]
                if not same_identity:
                    raise ValueError("prerequisite evidence crosses an identity boundary")
                if len({exchange.action_id for exchange in same_identity}) != 1:
                    raise ValueError("prerequisite evidence hash maps to ambiguous actions")
                referenced_actions.update(exchange.action_id for exchange in same_identity)
            if not {claim.prerequisite_action_id, claim.dependent_action_id} <= referenced_actions:
                raise ValueError("supported prerequisite must reference both actions")
        key = (
            claim.persona_id, claim.tenant_id,
            claim.prerequisite_action_id, claim.dependent_action_id,
        )
        prior = self._prerequisites.get(key)
        if prior and prior.status == "supported" and claim.status == "inferred":
            raise ValueError("cannot downgrade a supported prerequisite")
        self._prerequisites[key] = claim

    def authorization_matrix(self, *, object_id: str | None = None) -> list[dict[str, object]]:
        """Observed per-persona object reads, linked to an owner's read-back.

        This is a triage surface, not an authorization verdict. A 2xx response
        or matching body still needs an independently controlled verification.
        """
        captures = sorted(
            (
                row for row in self._captures.values()
                if row.object_id is not None and (object_id is None or row.object_id == object_id)
            ),
            key=lambda row: (row.observed_at, row.capture_id),
        )
        owners: dict[tuple[str, str, str, str, str], CapturedExchange] = {}
        for row in captures:
            if (
                row.method == "GET" and row.status_code == 200
                and row.persona_id == row.owner_persona_id
                and row.tenant_id == row.owner_tenant_id
                and row.ownership_artifact_id == row.response_artifact_id
            ):
                parsed = urlsplit(row.url)
                owners[(
                    f"{parsed.scheme}://{parsed.netloc}{parsed.path}", row.object_id or "",
                    row.persona_id, row.tenant_id, row.response_artifact_id,
                )] = row
        matrix: list[dict[str, object]] = []
        for row in captures:
            parsed = urlsplit(row.url)
            endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            owner = owners.get((
                endpoint, row.object_id or "", row.owner_persona_id or "",
                row.owner_tenant_id or "", row.ownership_artifact_id or "",
            ))
            owner_linked = bool(
                owner is not None
                and row.ownership_artifact_id == owner.response_artifact_id
            )
            matrix.append({
                "endpoint": endpoint,
                "method": row.method,
                "object_id": row.object_id,
                "persona_id": row.persona_id,
                "tenant_id": row.tenant_id,
                "owner_persona_id": row.owner_persona_id,
                "owner_tenant_id": row.owner_tenant_id,
                "status_code": row.status_code,
                "ownership_status": "owner_readback_linked" if owner_linked else "unverified_hint",
                "same_body_as_owner": (
                    row.response_body_sha256 == owner.response_body_sha256
                    if owner_linked and row.response_body_sha256 and owner.response_body_sha256
                    else None
                ),
                "evidence_hash": row.evidence_hash,
                "capture_id": row.capture_id,
                "request_artifact_id": row.request_artifact_id,
                "response_artifact_id": row.response_artifact_id,
                "ownership_artifact_id": row.ownership_artifact_id if owner_linked else None,
                "claim_status": "observation_only",
            })
        return matrix

    def snapshot(self, *, persona_id: str | None = None) -> dict[str, object]:
        """Return JSON-ready mapping with no query values, tokens, or bodies."""
        captures = sorted(
            (x for x in self._captures.values() if persona_id is None or x.persona_id == persona_id),
            key=lambda x: (x.observed_at, x.capture_id),
        )
        routes: dict[tuple[str, str, str, str], dict[str, object]] = {}
        actions: dict[tuple[str, str, str, str], dict[str, object]] = {}
        sessions: dict[tuple[str, str, str], list[CapturedExchange]] = {}
        transitions: list[dict[str, object]] = []
        objects: list[dict[str, object]] = []

        for exchange in captures:
            parsed = urlsplit(exchange.url)
            path, template, template_status = _route_shape(exchange)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            route_key = (exchange.persona_id, exchange.tenant_id, exchange.method, origin + template)
            route = routes.setdefault(route_key, {
                "persona_id": exchange.persona_id,
                "tenant_id": exchange.tenant_id,
                "method": exchange.method,
                "origin": origin,
                "template": template,
                "template_status": template_status,
                "observed_paths": [],
                "evidence_hashes": [],
                "capture_ids": [],
            })
            if path not in route["observed_paths"]:
                route["observed_paths"].append(path)
            route["evidence_hashes"].append(exchange.evidence_hash)
            route["capture_ids"].append(exchange.capture_id)
            if route["template_status"] != template_status:
                route["template_status"] = "mixed_sources"

            action_key = (exchange.persona_id, exchange.tenant_id, exchange.session_id, exchange.action_id)
            action = actions.setdefault(action_key, {
                "persona_id": exchange.persona_id,
                "tenant_id": exchange.tenant_id,
                "session_id": exchange.session_id,
                "action_id": exchange.action_id,
                "status": "observed_request_response",
                "status_codes": [],
                "evidence_hashes": [],
                "capture_ids": [],
            })
            if exchange.status_code not in action["status_codes"]:
                action["status_codes"].append(exchange.status_code)
            action["evidence_hashes"].append(exchange.evidence_hash)
            action["capture_ids"].append(exchange.capture_id)
            sessions.setdefault((exchange.persona_id, exchange.tenant_id, exchange.session_id), []).append(exchange)

            if exchange.object_id is not None:
                objects.append({
                    "persona_id": exchange.persona_id,
                    "tenant_id": exchange.tenant_id,
                    "object_id": exchange.object_id,
                    "owner_persona_id": exchange.owner_persona_id,
                    "owner_tenant_id": exchange.owner_tenant_id,
                    "ownership_status": "observed_readback" if exchange.ownership_artifact_id else "hint",
                    "ownership_artifact_id": exchange.ownership_artifact_id,
                    "evidence_hash": exchange.evidence_hash,
                    "capture_id": exchange.capture_id,
                })
            if exchange.state_before is not None and exchange.state_before != exchange.state_after:
                transitions.append({
                    "persona_id": exchange.persona_id,
                    "tenant_id": exchange.tenant_id,
                    "session_id": exchange.session_id,
                    "action_id": exchange.action_id,
                    "from": exchange.state_before,
                    "to": exchange.state_after,
                    "status": (
                        "observed_readback" if exchange.state_before_artifact_id
                        and exchange.state_after_artifact_id else "inferred"
                    ),
                    "before_artifact_id": exchange.state_before_artifact_id,
                    "after_artifact_id": exchange.state_after_artifact_id,
                    "evidence_hash": exchange.evidence_hash,
                    "capture_id": exchange.capture_id,
                })

        sequence_edges: list[dict[str, object]] = []
        for (persona, tenant, session), events in sessions.items():
            for previous, current in zip(events, events[1:]):
                if previous.action_id != current.action_id:
                    sequence_edges.append({
                        "persona_id": persona,
                        "tenant_id": tenant,
                        "session_id": session,
                        "before_action_id": previous.action_id,
                        "after_action_id": current.action_id,
                        "status": "temporal_only",
                        "evidence_hashes": [previous.evidence_hash, current.evidence_hash],
                        "capture_ids": [previous.capture_id, current.capture_id],
                    })

        prerequisites = [
            {
                "persona_id": x.persona_id,
                "tenant_id": x.tenant_id,
                "prerequisite_action_id": x.prerequisite_action_id,
                "dependent_action_id": x.dependent_action_id,
                "status": x.status,
                "evidence_hashes": list(x.evidence_hashes),
                "rationale": x.rationale,
            }
            for x in self._prerequisites.values()
            if persona_id is None or x.persona_id == persona_id
        ]
        return {
            "capture_count": len(captures),
            "route_count": len(routes),
            "action_count": len(actions),
            "routes": list(routes.values()),
            "actions": list(actions.values()),
            "sequence_edges": sequence_edges,
            "state_transitions": transitions,
            "prerequisites": prerequisites,
            "objects": objects,
            "authorization_matrix": self.authorization_matrix(),
        }
