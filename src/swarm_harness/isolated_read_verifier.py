"""Capture independent read controls inside a lease-isolated RPC worker.

This worker cannot declare a finding. It returns artifact references only;
the controller reopens the bytes and applies the durable freshness gate.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import secrets
from typing import Callable

from .auth_discovery import AuthPlan, ObservedProtectedObject
from .authz_worker import EvidenceStore, read_control_plan
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxyTransportError


VERIFIER_ROLES = (
    "owner_login", "owner_identity", "peer_login", "peer_identity",
    "owner_export", "peer_export", "wrong_object", "unauthenticated",
    "protected_object", "candidate",
)


def verifier_logical_tickets(
    mission: MissionTicket, descriptor: ObservedProtectedObject,
    plan: AuthPlan,
) -> tuple[MissionTicket, MissionTicket, MissionTicket]:
    """Use persona-specific auth guards under the one durable union lease."""

    control = read_control_plan(descriptor, plan.identity_url)
    union = set(mission.request_allowlist)

    def logical(persona: str, suffix: str,
                routes: tuple[tuple[str, str], ...]) -> MissionTicket:
        if not set(routes).issubset(union):
            raise PolicyBlocked("logical proof step exceeds verifier lease allowlist")
        return MissionTicket(
            engagement_id=mission.engagement_id, target_url=mission.target_url,
            persona=persona, hypothesis=mission.hypothesis,
            permitted_tools=mission.permitted_tools,
            permitted_actions=mission.permitted_actions,
            expected_evidence=mission.expected_evidence,
            success_criterion=mission.success_criterion,
            stop_criterion=mission.stop_criterion,
            request_budget=mission.request_budget,
            request_allowlist=routes,
            ticket_id=mission.ticket_id + "-" + suffix,
        )

    return (
        logical(descriptor.owner_persona, "owner", (
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", control.owner_export_url),
        )),
        logical(descriptor.attacker_persona, "peer", (
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", control.peer_export_url), ("GET", control.wrong_object_url),
            ("GET", control.owner_object_url), ("GET", control.owner_export_url),
        )),
        logical("unauthenticated", "unauth", (("GET", control.owner_export_url),)),
    )


@dataclass(slots=True)
class IsolatedReadVerifierCapture:
    policy: EngagementPolicy
    plan: AuthPlan
    descriptor: ObservedProtectedObject
    artifacts: EvidenceStore
    store: object
    executor_for_lease: Callable[[Lease], ExecutorFactory]

    def execute(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        control = read_control_plan(self.descriptor, self.plan.identity_url)
        owner_ticket, peer_ticket, unauth_ticket = verifier_logical_tickets(
            mission, self.descriptor, self.plan,
        )
        logical_ids = {item.ticket_id for item in (owner_ticket, peer_ticket, unauth_ticket)}
        parent_routes = set(mission.request_allowlist)
        refs: dict[str, str] = {}
        serial = 0

        def reserve(ticket: MissionTicket, method: str, url: str, _action: str) -> None:
            nonlocal serial
            if (ticket.ticket_id not in logical_ids or (method, url) not in parent_routes
                    or ticket.engagement_id != mission.engagement_id):
                raise PolicyBlocked("logical proof request exceeds verifier lease")
            serial += 1
            self.store.reserve_requests(lease, 1, f"verify:{lease.lease_id}:{serial}")

        def capture(role: str, exchange):
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json", "controller-owned",
                False, producer_lease=lease,
            )
            refs[role] = digest
            return exchange

        def result(verdict: WorkerVerdict) -> WorkerResult:
            return WorkerResult(
                mission.ticket_id, verdict, tuple(refs.values()),
                detail=json.dumps({"verifier_refs": refs}, sort_keys=True,
                                  separators=(",", ":")),
            )

        owner_adapter = BrokeredHttpAdapter(
            self.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        peer_adapter = BrokeredHttpAdapter(
            self.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        unauth = self.executor_for_lease(lease)(
            PolicyEnforcer(self.policy), reserve, lambda *_args: None,
        )
        owner_login = peer_login = None

        def authenticate(adapter: BrokeredHttpAdapter, ticket: MissionTicket,
                         persona: str, tenant: str, prefix: str):
            login = adapter.authenticate(
                ticket, session_id="verify-" + secrets.token_hex(12),
                expected_tenant=tenant,
                password=self.plan.password_for_persona(persona),
                login_url=self.plan.login_url,
                identity_url=self.plan.identity_url,
                token_lifetime=self.plan.credential_lifetime,
            )
            capture(prefix + "_login", login.login_exchange)
            capture(prefix + "_identity", login.identity_exchange)
            return login

        try:
            owner_login = authenticate(
                owner_adapter, owner_ticket, self.descriptor.owner_persona,
                self.descriptor.owner_tenant, "owner",
            )
            peer_login = authenticate(
                peer_adapter, peer_ticket, self.descriptor.attacker_persona,
                self.descriptor.attacker_tenant, "peer",
            )
            capture("owner_export", owner_adapter.request(
                owner_login.key, owner_ticket, method="GET",
                url=control.owner_export_url, action="read",
            ))
            capture("peer_export", peer_adapter.request(
                peer_login.key, peer_ticket, method="GET",
                url=control.peer_export_url, action="read",
            ))
            capture("wrong_object", peer_adapter.request(
                peer_login.key, peer_ticket, method="GET",
                url=control.wrong_object_url, action="read",
            ))
            capture("unauthenticated", unauth.request(
                unauth_ticket, method="GET", url=control.owner_export_url,
                action="read",
            ))
            capture("protected_object", peer_adapter.request(
                peer_login.key, peer_ticket, method="GET",
                url=control.owner_object_url, action="read",
            ))
            capture("candidate", peer_adapter.request(
                peer_login.key, peer_ticket, method="GET",
                url=control.owner_export_url, action="read",
            ))
            return result(WorkerVerdict.OBSERVED)
        except BrokeredAuthenticationError as exc:
            for index, exchange in enumerate(exc.exchanges):
                capture(f"failed_auth_{index}", exchange)
            return result(WorkerVerdict.BLOCKED)
        except (PolicyBlocked, ProxyTransportError, OSError, TimeoutError, ValueError):
            return result(WorkerVerdict.INCOMPLETE)
        finally:
            if owner_login is not None:
                owner_adapter.close_session(owner_login.key)
            if peer_login is not None:
                peer_adapter.close_session(peer_login.key)
