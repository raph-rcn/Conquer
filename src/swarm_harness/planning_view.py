"""Bounded controller read models for evidence-led planning.

Planning snapshot records omit raw exchanges, credentials, response bodies,
observation summaries, and event payloads. They are still engagement metadata
and must not be forwarded to an external model without a separate data-class
decision. Artifact hashes are references, not proof that their contents remain
readable. The verifier candidate view is a privileged controller record: its
mission and impact text must not be treated as model-safe redacted data.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from .contracts import TicketStatus

if TYPE_CHECKING:
    from .storage import StoredTicket


@dataclass(frozen=True, slots=True)
class PlanningTicket:
    ticket_id: str
    persona: str
    status: TicketStatus
    prerequisites: tuple[str, ...]
    permitted_actions: tuple[str, ...]
    resource_locks: tuple[str, ...]
    attempt: int
    requests_reserved: int
    request_budget: int
    result_evidence_ids: tuple[str, ...]
    result_evidence_truncated: bool


@dataclass(frozen=True, slots=True)
class PlanningCapture:
    capture_id: str
    ticket_id: str
    evidence_hash: str
    observed_at: datetime
    persona_id: str
    tenant_id: str
    action_id: str
    method: str
    status_code: int
    route_template: str | None
    owner_persona_id: str | None
    owner_tenant_id: str | None
    ownership_artifact_id: str | None
    state_before_artifact_id: str | None
    state_after_artifact_id: str | None


@dataclass(frozen=True, slots=True)
class PlanningObservation:
    observation_id: str
    ticket_id: str
    persona: str
    source: str
    confidence: str
    artifact_sha256: str
    observed_at: datetime
    lease_bound: bool


@dataclass(frozen=True, slots=True)
class PlanningEvent:
    event_id: int
    ticket_id: str | None
    event_type: str
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class PlanningSnapshot:
    engagement_id: str
    policy_version: str
    policy_hash: str
    generated_at: datetime
    highest_event_id: int
    tickets: tuple[PlanningTicket, ...]
    captures: tuple[PlanningCapture, ...]
    observations: tuple[PlanningObservation, ...]
    events: tuple[PlanningEvent, ...]
    captures_truncated: bool
    observations_truncated: bool
    events_truncated: bool


@dataclass(frozen=True, slots=True)
class ReadyVerificationCandidate:
    candidate_id: str
    engagement_id: str
    hunter_ticket_id: str
    hunter_worker_id: str
    owner_persona: str
    attacker_persona: str
    protected_effect: str
    baseline_artifacts: tuple[str, ...]
    proof_artifacts: tuple[str, ...]
    control_artifacts: tuple[str, ...]
    hunter_ticket: StoredTicket
    assigned_verifier_ticket_id: str | None
    assigned_verifier_worker_id: str | None
