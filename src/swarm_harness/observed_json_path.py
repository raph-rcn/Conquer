"""Bounded controller path from accepted JSON ownership to independent proof.

No route or object ID comes from a fixture's hidden truth. This controller
re-reads lease-accepted raw captures, admits exact read-only tickets, and lets
a separately leased verifier decide whether a protected effect was reproduced.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
import json
from typing import Callable, Mapping

from .auth_discovery import (
    AuthPlan, ObjectSchema, ObservedProtectedObject, _raw_capture,
    derive_observed_objects,
)
from .authz_assessment import ProtectedAccessExpectation
from .authz_verifier import ObservedReadVerifier
from .authz_worker import EvidenceStore, ObservedReadWorker, build_observed_read_ticket
from .brokered_http import ExecutorFactory
from .contracts import EngagementPolicy, TicketStatus
from .coordination import DynamicCoordinator, Lease
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor
from .storage import PostgresStore
from .verifier_followup import FollowupOutcome, VerifierFollowupController


class RouteDisposition(StrEnum):
    ADMITTED = "ADMITTED"
    AMBIGUOUS = "AMBIGUOUS"
    UNOWNED = "UNOWNED"
    POLICY_BLOCKED = "POLICY_BLOCKED"


@dataclass(frozen=True, slots=True)
class RouteDecision:
    owner_object_id: str
    target_url: str
    disposition: RouteDisposition
    reason: str
    ticket_id: str | None = None


@dataclass(frozen=True, slots=True)
class JsonPathOutcome:
    decisions: tuple[RouteDecision, ...]
    followups: tuple[FollowupOutcome, ...]
    observed_descriptor_count: int
    untested_descriptor_count: int


def _untested_descriptor_count(
    store: PostgresStore, descriptor_count: int,
    selected: Mapping[str, ObservedProtectedObject],
) -> int:
    """Count only durable candidate or negative results as tested routes."""

    tested = sum(
        store.ticket_status(ticket_id) in {TicketStatus.CANDIDATE, TicketStatus.CLEAN}
        for ticket_id in selected
    )
    return max(0, descriptor_count - tested)


@dataclass(frozen=True, slots=True)
class _SelectedTicketStore:
    """Keep the shared coordinator from leasing unrelated ready work."""

    store: PostgresStore
    ticket_id: str

    async def list_ready(self):
        return tuple(ticket for ticket in await self.store.list_ready()
                     if ticket.id == self.ticket_id)

    async def list_unfinished(self):
        return tuple(ticket_id for ticket_id in await self.store.list_unfinished()
                     if ticket_id == self.ticket_id)

    def __getattr__(self, name: str):
        return getattr(self.store, name)


class ObservedJsonPathController:
    """Select only unambiguous owner/peer pairs from durable source captures."""

    def __init__(
        self, store: PostgresStore, policy: EngagementPolicy, plan: AuthPlan,
        artifacts: EvidenceStore, artifact_path: Callable[[str], str],
        executor_for_lease: Callable[[Lease], ExecutorFactory] | None,
        access_contract: ProtectedAccessExpectation, *,
        owner_persona: str, owner_tenant: str,
        peer_persona: str, peer_tenant: str,
        schema: ObjectSchema = ObjectSchema(), max_routes: int = 2,
    ) -> None:
        if (store.engagement_id != policy.engagement_id
                or not 1 <= max_routes <= 4
                or owner_persona == peer_persona or owner_tenant == peer_tenant
                or owner_persona not in policy.allowed_personas
                or peer_persona not in policy.allowed_personas
                or plan.tenant_by_persona.get(owner_persona) != owner_tenant
                or plan.tenant_by_persona.get(peer_persona) != peer_tenant
                or not isinstance(access_contract, ProtectedAccessExpectation)):
            raise ValueError("observed JSON path needs scoped distinct personas and owner-only contract")
        if (schema.id_field != "id" or schema.owner_field != "owner"
                or schema.tenant_field != "tenant" or schema.candidate_href_field != access_contract.href_relation
                or schema.protected_kind_field != "kind"
                or schema.protected_value_field != "marker"
                or schema.protected_kind_value != access_contract.resource_kind):
            raise ValueError("configured JSON schema differs from supported proof parser")
        self.store, self.policy, self.plan = store, policy, plan
        self.artifacts, self.artifact_path = artifacts, artifact_path
        self.executor_for_lease = executor_for_lease
        self.access_contract = access_contract
        self.owner_persona, self.owner_tenant = owner_persona, owner_tenant
        self.peer_persona, self.peer_tenant = peer_persona, peer_tenant
        self.schema, self.max_routes = schema, max_routes

    def _accepted_sources(self, item: ObservedProtectedObject) -> dict[str, tuple[str, ...]]:
        refs = (
            item.owner_login_ref, item.owner_identity_ref,
            item.owner_object_ref, item.owner_candidate_ref,
            item.attacker_login_ref, item.attacker_identity_ref,
            item.attacker_object_ref, item.attacker_candidate_ref,
        )
        snapshot = self.store.planning_snapshot(item.source_ticket_ids, limit=200)
        if (snapshot.engagement_id != self.policy.engagement_id
                or snapshot.captures_truncated or len(snapshot.tickets) != len(item.source_ticket_ids)
                or any(ticket.status is not TicketStatus.OBSERVED
                       or ticket.result_evidence_truncated for ticket in snapshot.tickets)):
            raise ValueError("source tickets are incomplete, truncated, or from another engagement")
        source: dict[str, tuple[str, ...]] = {}
        matched: set[str] = set()
        for ticket in snapshot.tickets:
            accepted = tuple(dict.fromkeys(ref for ref in refs
                                           if ref in ticket.result_evidence_ids))
            if not accepted:
                raise ValueError("source ticket lacks accepted artifact")
            source[ticket.ticket_id] = accepted
            matched.update(accepted)
        if matched != set(refs) or set(source) != set(item.source_ticket_ids):
            raise ValueError("ownership evidence is absent from accepted lease results")

        critical = {
            (item.owner_persona, item.owner_object_url),
            (item.owner_persona, item.candidate_url),
            (item.attacker_persona, item.attacker_object_url),
            (item.attacker_persona, item.attacker_candidate_url),
        }
        values: dict[tuple[str, str], set[bytes]] = {key: set() for key in critical}
        for capture in snapshot.captures:
            ticket = next((row for row in snapshot.tickets
                           if row.ticket_id == capture.ticket_id), None)
            if (ticket is None or capture.evidence_hash not in ticket.result_evidence_ids
                    or capture.action_id != "discovery_target"
                    or capture.status_code != 200 or capture.method != "GET"):
                continue
            try:
                raw, payload = _raw_capture(self.artifacts.get, capture.evidence_hash)
            except ValueError:
                raise ValueError("accepted source raw capture is unavailable") from None
            key = capture.persona_id, raw["url"]
            if key not in values:
                continue
            if not isinstance(payload, dict):
                raise ValueError("critical ownership capture is not JSON object")
            values[key].add(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        if any(len(rows) != 1 for rows in values.values()):
            raise ValueError("critical owner/peer route has missing or conflicting captures")
        owner_object = json.loads(next(iter(values[(item.owner_persona, item.owner_object_url)])))
        peer_object = json.loads(next(iter(values[(item.attacker_persona, item.attacker_object_url)])))
        if (owner_object.get("id") != item.owner_object_id
                or owner_object.get("owner") != item.owner_persona
                or owner_object.get("tenant") != item.owner_tenant
                or peer_object.get("id") != item.attacker_object_id
                or peer_object.get("owner") != item.attacker_persona
                or peer_object.get("tenant") != item.attacker_tenant):
            raise ValueError("object ownership is unowned or disagrees with descriptor")
        return source

    def _strict_factory(self, lease: Lease) -> ExecutorFactory:
        if self.executor_for_lease is None:
            raise PolicyBlocked("host observed read execution was not configured")
        factory = self.executor_for_lease(lease)
        def guarded(enforcer, reserve, guard):
            executor = factory(enforcer, reserve, guard)
            if (not isinstance(executor, ProxiedHttpExecutor)
                    or not executor.proxy.requires_grant):
                raise PolicyBlocked("observed read requires strict relay grant")
            return executor
        return guarded

    def admit_routes(
        self, discovery_ticket_ids: tuple[str, ...],
    ) -> tuple[tuple[RouteDecision, ...], dict[str, ObservedProtectedObject], int]:
        """Admit only exact observed read tickets; perform no target requests."""

        if (not discovery_ticket_ids or len(discovery_ticket_ids) > 64
                or len(set(discovery_ticket_ids)) != len(discovery_ticket_ids)):
            raise ValueError("observed read needs 1–64 exact discovery ticket IDs")
        descriptors = derive_observed_objects(
            self.store, self.artifacts.get, discovery_ticket_ids,
            owner_persona=self.owner_persona, owner_tenant=self.owner_tenant,
            attacker_persona=self.peer_persona, attacker_tenant=self.peer_tenant,
            schema=self.schema, policy=self.policy,
        )
        # A ticket ID is bound to the owner's candidate URL, not to the peer
        # baseline. More than one accepted peer baseline for that route is an
        # ambiguous control plan and must not silently choose one.
        by_route: dict[tuple[str, str], list[ObservedProtectedObject]] = {}
        for item in descriptors:
            by_route.setdefault((item.owner_object_id, item.candidate_url), []).append(item)
        decisions: list[RouteDecision] = []
        selected: dict[str, ObservedProtectedObject] = {}
        for route, group in sorted(by_route.items()):
            item = group[0]
            if len(selected) >= self.max_routes:
                break
            if len(group) != 1:
                decisions.append(RouteDecision(item.owner_object_id, item.candidate_url,
                                               RouteDisposition.AMBIGUOUS,
                                               "multiple accepted descriptions of the same route"))
                continue
            try:
                sources = self._accepted_sources(item)
                ticket = build_observed_read_ticket(self.policy, self.plan, item)
                allowed = set(ticket.mission.request_allowlist)
                if (ticket.mission.persistent_action
                        or set(ticket.mission.permitted_actions) != {"authenticate", "read"}
                        or any(method != "GET" and (method, url) != ("POST", self.plan.login_url)
                               for method, url in allowed)):
                    raise PolicyBlocked("test ticket contains a mutation or an unapproved method")
                for _method, url in allowed:
                    PolicyEnforcer(self.policy).check_url(url)
            except ValueError as exc:
                reason = ("unowned" if "unowned" in str(exc) else "ambiguous or missing ownership evidence")
                decisions.append(RouteDecision(item.owner_object_id, item.candidate_url,
                                               RouteDisposition.UNOWNED if reason == "unowned" else RouteDisposition.AMBIGUOUS,
                                               reason))
                continue
            except PolicyBlocked:
                decisions.append(RouteDecision(item.owner_object_id, item.candidate_url,
                                               RouteDisposition.POLICY_BLOCKED,
                                               "exact read route is outside policy"))
                continue
            admitted = self.store.admit_evidence_derived_ticket(ticket, sources)
            selected[ticket.id] = item
            decisions.append(RouteDecision(item.owner_object_id, item.candidate_url,
                                           RouteDisposition.ADMITTED,
                                           ("accepted ownership and exact read controls"
                                            if admitted else "same evidence-derived ticket already admitted"),
                                           ticket.id))
        return tuple(decisions), selected, len(descriptors)

    async def run(self, discovery_ticket_ids: tuple[str, ...]) -> JsonPathOutcome:
        if self.executor_for_lease is None:
            raise ValueError("host execution requires an explicit strict relay factory")
        decisions, selected, descriptor_count = self.admit_routes(discovery_ticket_ids)
        for ticket_id, item in selected.items():
            worker = ObservedReadWorker(
                self.policy, self.plan, item, self.artifacts,
                self.artifact_path, self.store, self._strict_factory,
            )
            await DynamicCoordinator(
                _SelectedTicketStore(self.store, ticket_id), worker,
                owner="observed-json-hunter", max_workers=1,
                max_spend_usd=Decimal("0"), lease_seconds=90, deadline_seconds=60,
                max_processed_tickets=1,
            ).run_until_idle()
        followups: tuple[FollowupOutcome, ...] = ()
        if selected:
            verifier = ObservedReadVerifier(
                self.policy, self.plan, selected, self.store,
                self.artifacts, self.artifact_path, self.access_contract,
            )
            followups = await VerifierFollowupController(
                self.store, (verifier.registration(),), lease_seconds=90,
            ).run_ready(limit=self.max_routes)
        return JsonPathOutcome(
            decisions, followups, descriptor_count,
            _untested_descriptor_count(self.store, descriptor_count, selected),
        )
