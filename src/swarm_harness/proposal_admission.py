"""Bounded model proposal admission for synthetic, evidence-backed planning.

A provider selects one label. Only a registered controller template can turn
that label into a ticket. The provider cannot choose an HTTP request, persona,
tool, finding status, or verification result. The caller must commit the
returned child with its planner-lease artifact in ``WorkerResult.new_tickets``;
PostgreSQL rechecks provenance and policy in that transaction.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json
import re
from typing import Callable, Mapping

from .contracts import EngagementPolicy
from .coordination import Lease
from .model_adapter import ModelCall, ModelCallResult, SuggestionProvider
from .policy import PolicyEnforcer
from .storage import StoredTicket


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_LABEL = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}\Z")
DEFER_PROPOSAL = "defer"


class ProposalRejected(ValueError):
    """The provider or controller template failed a bounded admission check."""


@dataclass(frozen=True, slots=True)
class PlanningSummary:
    """Controller-authored synthetic summary; source references are audit metadata.

    Source artifacts may contain sensitive bytes and are never included in the
    model call. The text must be constructed from a synthetic/local fixture or
    an independently reviewed redaction projection. This type cannot establish
    that arbitrary free text is safe to send to an external provider.
    """

    task_summary: str
    source_evidence_ids: tuple[str, ...]
    permitted_proposals: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            not self.source_evidence_ids
            or len(self.source_evidence_ids) > 16
            or len(set(self.source_evidence_ids)) != len(self.source_evidence_ids)
            or any(_SHA256.fullmatch(item) is None for item in self.source_evidence_ids)
        ):
            raise ValueError("planning summary needs bounded unique source artifact IDs")
        if (
            not 1 <= len(self.permitted_proposals) <= 8
            or len(set(self.permitted_proposals)) != len(self.permitted_proposals)
            or any(_LABEL.fullmatch(item) is None for item in self.permitted_proposals)
        ):
            raise ValueError("planning labels must be bounded identifiers")
        # Reuse the adapter's synthetic prompt and control-character limits.
        ModelCall(self.task_summary, self.source_evidence_ids, self.permitted_proposals)

    def artifact_bytes(self) -> bytes:
        return json.dumps(
            {
                "schema": "synthetic-planning-summary-v1",
                "task_summary": self.task_summary,
                "source_evidence_ids": self.source_evidence_ids,
                "permitted_proposals": self.permitted_proposals,
            },
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")

    def model_call(self, summary_artifact_id: str) -> ModelCall:
        if _SHA256.fullmatch(summary_artifact_id) is None:
            raise ValueError("planning artifact ID is not a SHA-256 digest")
        return ModelCall(
            task_summary=self.task_summary,
            evidence_ids=(summary_artifact_id,),
            permitted_proposals=self.permitted_proposals,
        )


@dataclass(frozen=True, slots=True)
class ProposalTemplate:
    """A controller-owned builder and its explicit child bounds."""

    build: Callable[[Lease, PlanningSummary], StoredTicket]
    allowed_tools: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    max_request_budget: int
    max_cost_usd: Decimal = Decimal("0")
    allow_persistent: bool = False

    def __post_init__(self) -> None:
        if (
            not callable(self.build)
            or not self.allowed_tools or not self.allowed_actions
            or not isinstance(self.max_request_budget, int)
            or isinstance(self.max_request_budget, bool)
            or self.max_request_budget < 1
            or not isinstance(self.max_cost_usd, Decimal)
            or not self.max_cost_usd.is_finite()
            or self.max_cost_usd < 0
        ):
            raise ValueError("proposal template needs finite positive execution bounds")


@dataclass(frozen=True, slots=True)
class AdmittedProposal:
    """A validated child proposal, not a finding or committed ticket."""

    child_ticket: StoredTicket | None
    evidence_ids: tuple[str, ...]
    proposed_action: str
    model_id: str
    reservation_key: str
    charged_usd: Decimal

    def audit_bytes(self, summary_artifact_id: str,
                    source_evidence_ids: tuple[str, ...]) -> bytes:
        """Redacted, canonical outcome for the planner's accepted lease.

        The provider's free-form text, raw response, prompt, and target URL
        never enter this artifact. A child ID records controller admission
        intent; only the later PostgreSQL result event commits the child.
        """

        if (_SHA256.fullmatch(summary_artifact_id) is None
                or not source_evidence_ids
                or any(_SHA256.fullmatch(ref) is None for ref in source_evidence_ids)):
            raise ValueError("proposal audit needs bounded artifact identities")
        return json.dumps({
            "schema": "synthetic-model-decision-v1",
            "state": "SELECTED" if self.child_ticket is not None else "DEFERRED",
            "summary_artifact_id": summary_artifact_id,
            "source_evidence_ids": source_evidence_ids,
            "proposed_action": self.proposed_action,
            "child_ticket_id": self.child_ticket.id if self.child_ticket is not None else None,
            "model_id": self.model_id,
            "reservation_key": self.reservation_key,
            "charged_usd": str(self.charged_usd),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class ProposalBroker:
    def __init__(
        self,
        provider: SuggestionProvider,
        policy: EngagementPolicy,
        read_planner_artifact: Callable[[Lease, str], bytes],
        require_source_evidence: Callable[[Lease, tuple[str, ...]], None],
        templates: Mapping[str, ProposalTemplate],
    ) -> None:
        if (not templates or DEFER_PROPOSAL in templates
                or any(_LABEL.fullmatch(label) is None for label in templates)):
            raise ValueError("proposal templates require bounded labels")
        self.provider = provider
        self.policy = policy
        self.read_planner_artifact = read_planner_artifact
        self.require_source_evidence = require_source_evidence
        self.templates = dict(templates)

    @staticmethod
    def reservation_key(ticket_id: str, summary_artifact_id: str) -> str:
        digest = hashlib.sha256(
            (ticket_id + "\0" + summary_artifact_id).encode("utf-8")
        ).hexdigest()
        return "planner-v1:" + digest

    def plan(
        self, lease: Lease, summary: PlanningSummary, summary_artifact_id: str,
    ) -> AdmittedProposal:
        mission = lease.ticket.mission
        if mission.engagement_id != self.policy.engagement_id:
            raise ProposalRejected("planner lease belongs to another engagement")
        if (
            mission.permitted_tools != ("routerhub_chat",)
            or mission.permitted_actions != ("reason",)
            or mission.persistent_action
            or mission.request_allowlist
        ):
            raise ProposalRejected("planner ticket lacks isolated model-only authority")
        if not set(summary.permitted_proposals).issubset(self.templates.keys() | {DEFER_PROPOSAL}):
            raise ProposalRejected("summary includes an unregistered proposal label")
        call = summary.model_call(summary_artifact_id)
        # The supplied reader must verify the live lease and producer binding.
        # Checking the actual digest and exact canonical bytes prevents a
        # changed artifact or model prompt from silently altering its meaning.
        artifact = self.read_planner_artifact(lease, summary_artifact_id)
        if (
            not isinstance(artifact, bytes)
            or hashlib.sha256(artifact).hexdigest() != summary_artifact_id
            or artifact != summary.artifact_bytes()
        ):
            raise ProposalRejected("planner artifact bytes disagree with the model call")
        # A hash in a synthetic summary is not itself proof that the referenced
        # parent artifact belongs to this engagement or a completed source.
        self.require_source_evidence(lease, summary.source_evidence_ids)
        reservation_key = self.reservation_key(mission.ticket_id, summary_artifact_id)
        result = self.provider.suggest(lease, call, reservation_key=reservation_key)
        if not isinstance(result, ModelCallResult):
            raise ProposalRejected("provider result has no typed accounting")
        suggestion = result.suggestion
        if (
            suggestion.proposed_action not in summary.permitted_proposals
            or suggestion.evidence_ids != (summary_artifact_id,)
            or result.reservation_key != reservation_key
            or not isinstance(result.model_id, str)
            or _MODEL_ID.fullmatch(result.model_id) is None
            or not isinstance(result.charged_usd, Decimal)
            or not result.charged_usd.is_finite()
            or result.charged_usd < 0
            or result.charged_usd > lease.ticket.max_cost_usd
        ):
            raise ProposalRejected("provider result exceeds the admitted proposal or evidence")
        if suggestion.proposed_action == DEFER_PROPOSAL:
            return AdmittedProposal(
                None, (summary_artifact_id,), DEFER_PROPOSAL,
                result.model_id, reservation_key, result.charged_usd,
            )
        template = self.templates[suggestion.proposed_action]
        child = template.build(lease, summary)
        if not isinstance(child, StoredTicket):
            raise ProposalRejected("controller template did not return a canonical stored ticket")
        proposed = child.mission
        if (
            proposed.engagement_id != mission.engagement_id
            or proposed.ticket_id == mission.ticket_id
            or mission.ticket_id not in proposed.prerequisites
            or not proposed.request_allowlist
            or proposed.request_budget > template.max_request_budget
            or child.max_cost_usd > template.max_cost_usd
            or proposed.persistent_action and not template.allow_persistent
            or not set(proposed.permitted_tools).issubset(template.allowed_tools)
            or not set(proposed.permitted_actions).issubset(template.allowed_actions)
        ):
            raise ProposalRejected("controller template exceeded its registered child bounds")
        enforcer = PolicyEnforcer(self.policy)
        enforcer.check_ticket(proposed)
        for _, url in proposed.request_allowlist:
            enforcer.check_url(url)
        return AdmittedProposal(
            child, (summary_artifact_id,), suggestion.proposed_action,
            result.model_id, reservation_key, result.charged_usd,
        )
