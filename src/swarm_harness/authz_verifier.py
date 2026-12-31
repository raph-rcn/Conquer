"""Fresh independent proof for a discovered cross-persona private export.

The verifier has its own durable lease and controlled relay grant. It logs in
both personas again, reads back both identities, checks whole owner/peer
exports and three falsifying controls, then asks PostgreSQL to record the
decision. A hunter cannot run this registration under its own worker ID.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import secrets
import time
from typing import Callable, Mapping

from .auth_discovery import AuthPlan, ObservedProtectedObject
from .authz_assessment import (
    ProtectedAccessExpectation, ReadOutcome, assess_cross_persona_read,
)
from .authz_worker import EvidenceStore, read_control_plan
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter
from .contracts import CandidateStatus, EngagementPolicy, MissionTicket
from .coordination import Lease
from .egress_proxy import EgressLimits, start_egress_proxy
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor, ProxyTransportError
from .storage import PostgresStore, SessionFreshnessError, StoredTicket
from .verifier_followup import ProofReadyCandidate, VerifierRegistration


def build_observed_read_verifier_ticket(
    policy: EngagementPolicy, plan: AuthPlan, descriptor: ObservedProtectedObject,
    candidate: ProofReadyCandidate, ticket_id: str,
) -> StoredTicket:
    control = read_control_plan(descriptor, plan.identity_url)
    if (candidate.hunter_ticket.mission.target_url != descriptor.candidate_url
            or candidate.owner_persona != descriptor.owner_persona
            or candidate.attacker_persona != descriptor.attacker_persona):
        raise ValueError("verifier target or candidate persona differs from observed route")
    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=descriptor.candidate_url,
        persona=descriptor.attacker_persona,
        hypothesis="Independently reproduce an observed-link cross-persona export",
        permitted_tools=("proxied_http",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("fresh owner and peer identities", "whole private export",
                           "wrong object", "protected route", "unauthenticated denial",
                           "observed_read_freshness_v1"),
        success_criterion="exact owner export reaches peer with independent controls agreeing",
        stop_criterion="any identity, ownership, freshness, control, policy or budget disagreement",
        request_budget=10,
        request_allowlist=tuple(dict.fromkeys((
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", control.owner_export_url), ("GET", control.peer_export_url),
            ("GET", control.wrong_object_url), ("GET", control.owner_object_url),
        ))),
        prerequisites=(candidate.hunter_ticket_id,),
        resource_locks=(f"account:{descriptor.owner_persona}",
                        f"account:{descriptor.attacker_persona}",
                        f"object:{descriptor.owner_object_id}"),
        priority=10,
        idempotency_key=f"verifier:{ticket_id}", ticket_id=ticket_id,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return StoredTicket.from_mission(mission, max_attempts=1)


@dataclass(slots=True)
class ObservedReadVerifier:
    policy: EngagementPolicy
    plan: AuthPlan
    descriptors: Mapping[str, ObservedProtectedObject]
    store: PostgresStore
    artifacts: EvidenceStore
    artifact_path: Callable[[str], str]
    protected_access: ProtectedAccessExpectation
    worker_id: str = "independent-observed-read-verifier"

    def __post_init__(self) -> None:
        if not isinstance(self.protected_access, ProtectedAccessExpectation):
            raise ValueError("independent proof requires an explicit owner-only access contract")
        if any(
            descriptor.candidate_href_relation != self.protected_access.href_relation
            or descriptor.protected_kind != self.protected_access.resource_kind
            for descriptor in self.descriptors.values()
        ):
            raise ValueError("authorization contract does not cover the observed resource")

    def registration(self) -> VerifierRegistration:
        return VerifierRegistration(
            key="observed_read_v1", worker_id=self.worker_id,
            matches=lambda candidate: candidate.hunter_ticket_id in self.descriptors,
            build_ticket=lambda candidate, ticket_id: build_observed_read_verifier_ticket(
                self.policy, self.plan, self.descriptors[candidate.hunter_ticket_id],
                candidate, ticket_id,
            ),
            execute=self.execute,
            authorization_basis=self.protected_access,
        )

    def _source_sessions(
        self, descriptor: ObservedProtectedObject, hunter_ticket_id: str,
    ) -> tuple[str, str, tuple[str, str]]:
        source = self.store.planning_snapshot(descriptor.source_ticket_ids, limit=200)
        owner = [item.ticket_id for item in source.tickets
                 if descriptor.owner_login_ref in item.result_evidence_ids
                 and descriptor.owner_identity_ref in item.result_evidence_ids]
        peer = [item.ticket_id for item in source.tickets
                if descriptor.attacker_login_ref in item.result_evidence_ids
                and descriptor.attacker_identity_ref in item.result_evidence_ids]
        hunter = self.store.planning_snapshot((hunter_ticket_id,), limit=20)
        hunter_refs = hunter.tickets[0].result_evidence_ids
        if (len(owner) != 1 or len(peer) != 1 or len(hunter_refs) < 2):
            raise SessionFreshnessError("source or hunter login capture is not uniquely accepted")
        return owner[0], peer[0], (hunter_refs[0], hunter_refs[1])

    def execute(self, verifier_lease: Lease, candidate: ProofReadyCandidate) -> None:
        descriptor = self.descriptors[candidate.hunter_ticket_id]
        mission = verifier_lease.ticket.mission
        expected = build_observed_read_verifier_ticket(
            self.policy, self.plan, descriptor, candidate, mission.ticket_id,
        ).mission
        if mission != expected:
            raise ValueError("verifier lease differs from controller proof plan")
        control = read_control_plan(descriptor, self.plan.identity_url)
        parent_allowlist = set(mission.request_allowlist)
        refs: dict[str, str] = {}
        serial = 0

        def capture(name: str, exchange):
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json", self.artifact_path(digest),
                False, producer_lease=verifier_lease,
            )
            refs[name] = digest
            return exchange

        def reserve(logical: MissionTicket, method: str, url: str, _action: str) -> None:
            nonlocal serial
            if (method, url) not in parent_allowlist or logical.engagement_id != mission.engagement_id:
                raise PolicyBlocked("logical verifier request exceeds admitted union")
            serial += 1
            self.store.reserve_requests(verifier_lease, 1,
                                        f"verify:{verifier_lease.lease_id}:{serial}")

        def logical_ticket(persona: str, suffix: str, allowlist: tuple[tuple[str, str], ...]) -> MissionTicket:
            if not set(allowlist).issubset(parent_allowlist):
                raise ValueError("logical proof step is absent from verifier allowlist")
            return MissionTicket(
                engagement_id=mission.engagement_id, target_url=mission.target_url,
                persona=persona, hypothesis=mission.hypothesis,
                permitted_tools=mission.permitted_tools,
                permitted_actions=mission.permitted_actions,
                expected_evidence=mission.expected_evidence,
                success_criterion=mission.success_criterion,
                stop_criterion=mission.stop_criterion,
                request_budget=mission.request_budget,
                request_allowlist=allowlist,
                ticket_id=mission.ticket_id + "-" + suffix,
            )

        owner_ticket = logical_ticket(descriptor.owner_persona, "owner", (
            ("POST", self.plan.login_url), ("GET", self.plan.identity_url),
            ("GET", control.owner_export_url),
        ))
        peer_ticket = logical_ticket(descriptor.attacker_persona, "peer", (
            ("POST", self.plan.login_url), ("GET", self.plan.identity_url),
            ("GET", control.peer_export_url), ("GET", control.wrong_object_url),
            ("GET", control.owner_object_url), ("GET", control.owner_export_url),
        ))
        unauth_ticket = logical_ticket("unauthenticated", "unauth", (
            ("GET", control.owner_export_url),
        ))
        rate = self.policy.max_requests_per_second or 100.0
        burst = self.policy.max_request_burst or mission.request_budget
        final_status = CandidateStatus.BLOCKED
        reason = "proof did not reach a decision"
        owner_login = peer_login = None
        with start_egress_proxy(
            self.policy,
            EgressLimits(
                allowed_methods=("GET", "POST"), max_requests=mission.request_budget,
                requests_per_second=min(100.0, rate),
                burst=min(mission.request_budget, burst),
            ),
            strict_grants=True,
            ticket_admission=lambda ticket: self.store.current_lease_id(
                ticket.ticket_id, ticket,
            ) is not None,
            grant_active=lambda ticket_id: self.store.current_lease_id(ticket_id),
        ) as proxy:
            remaining = verifier_lease.expires_at_monotonic - time.monotonic()
            if remaining <= 0:
                raise PolicyBlocked("verifier lease expired before egress grant")
            now = datetime.now(timezone.utc)
            expires_at = now + timedelta(seconds=remaining)
            if self.policy.ends_at is not None:
                expires_at = min(expires_at, self.policy.ends_at)
            if expires_at <= now:
                raise PolicyBlocked("engagement window ended before verifier egress grant")
            token = proxy.issue_grant(
                mission, lease_id=verifier_lease.lease_id,
                expires_at=expires_at,
            )

            def grant_for(logical: MissionTicket) -> str:
                if (logical.ticket_id not in {owner_ticket.ticket_id, peer_ticket.ticket_id,
                                              unauth_ticket.ticket_id}
                        or not set(logical.request_allowlist).issubset(parent_allowlist)
                        or logical.engagement_id != mission.engagement_id):
                    raise PolicyBlocked("logical proof ticket exceeds the durable verifier lease")
                return token

            def executor_factory(enforcer, adapter_reserve, auth_guard):
                return ProxiedHttpExecutor(
                    enforcer, proxy, reserve_request=adapter_reserve,
                    grant_for_ticket=grant_for, auth_guard=auth_guard,
                )

            owner_adapter = BrokeredHttpAdapter(
                self.policy, reserve_request=reserve, executor_factory=executor_factory,
            )
            peer_adapter = BrokeredHttpAdapter(
                self.policy, reserve_request=reserve, executor_factory=executor_factory,
            )
            unauth = ProxiedHttpExecutor(
                PolicyEnforcer(self.policy), proxy, reserve_request=reserve,
                grant_for_ticket=grant_for,
            )

            def authenticate(adapter: BrokeredHttpAdapter, ticket: MissionTicket,
                             persona: str, tenant: str, prefix: str):
                password = self.plan.password_for_persona(persona)
                if self.plan.mode == "bearer_json":
                    login = adapter.authenticate(
                        ticket, session_id="verify-" + secrets.token_hex(12),
                        expected_tenant=tenant, password=password,
                        login_url=self.plan.login_url, identity_url=self.plan.identity_url,
                        token_lifetime=self.plan.credential_lifetime,
                    )
                else:
                    login = adapter.authenticate_cookie_json(
                        ticket, session_id="verify-" + secrets.token_hex(12),
                        expected_tenant=tenant, password=password,
                        login_url=self.plan.login_url, identity_url=self.plan.identity_url,
                        credential_lifetime=self.plan.credential_lifetime,
                        recipe=self.plan.cookie_recipe,
                    )
                capture(prefix + "_login", login.login_exchange)
                capture(prefix + "_identity", login.identity_exchange)
                return login

            try:
                owner_login = authenticate(
                    owner_adapter, owner_ticket, descriptor.owner_persona,
                    descriptor.owner_tenant, "owner",
                )
                peer_login = authenticate(
                    peer_adapter, peer_ticket, descriptor.attacker_persona,
                    descriptor.attacker_tenant, "peer",
                )
                owner_export = capture("owner_export", owner_adapter.request(
                    owner_login.key, owner_ticket, method="GET",
                    url=control.owner_export_url, action="read",
                ))
                peer_export = capture("peer_export", peer_adapter.request(
                    peer_login.key, peer_ticket, method="GET",
                    url=control.peer_export_url, action="read",
                ))
                wrong = capture("wrong_object", peer_adapter.request(
                    peer_login.key, peer_ticket, method="GET",
                    url=control.wrong_object_url, action="read",
                ))
                unauthenticated = capture("unauthenticated", unauth.request(
                    unauth_ticket, method="GET", url=control.owner_export_url,
                    action="read",
                ))
                protected = capture("protected_object", peer_adapter.request(
                    peer_login.key, peer_ticket, method="GET",
                    url=control.owner_object_url, action="read",
                ))
                candidate_exchange = capture("candidate", peer_adapter.request(
                    peer_login.key, peer_ticket, method="GET",
                    url=control.owner_export_url, action="read",
                ))
                assessment = assess_cross_persona_read(
                    control, owner_export=owner_export,
                    peer_identity=peer_login.identity_exchange,
                    peer_own_export=peer_export, wrong_object=wrong,
                    protected_object=protected, candidate=candidate_exchange,
                )
                if unauthenticated.status != 401:
                    final_status, reason = CandidateStatus.REJECTED, "unauthenticated control disagreed"
                elif assessment.outcome is ReadOutcome.CANDIDATE:
                    final_status, reason = CandidateStatus.VERIFIED, assessment.reason
                else:
                    final_status, reason = CandidateStatus.REJECTED, assessment.reason
            except BrokeredAuthenticationError as exc:
                for index, exchange in enumerate(exc.exchanges):
                    capture(f"failed_auth_{index}", exchange)
                final_status, reason = CandidateStatus.BLOCKED, str(exc)
            except (PolicyBlocked, ProxyTransportError, OSError, TimeoutError, ValueError,
                    json.JSONDecodeError) as exc:
                final_status, reason = CandidateStatus.BLOCKED, f"{type(exc).__name__}: {exc}"
            finally:
                if owner_login is not None:
                    owner_adapter.close_session(owner_login.key)
                if peer_login is not None:
                    peer_adapter.close_session(peer_login.key)
                proxy.revoke_grant(token)

        baseline = tuple(refs[name] for name in (
            "owner_login", "owner_identity", "peer_login", "peer_identity",
            "owner_export", "peer_export",
        ) if name in refs)
        proof = (refs["candidate"],) if "candidate" in refs else ()
        controls = tuple(refs[name] for name in (
            "wrong_object", "unauthenticated", "protected_object",
        ) if name in refs)
        freshness = {
            "owner_login": refs.get("owner_login", ""),
            "owner_identity": refs.get("owner_identity", ""),
            "peer_login": refs.get("peer_login", ""),
            "peer_identity": refs.get("peer_identity", ""),
        }
        source_owner, source_peer, hunter_refs = self._source_sessions(
            descriptor, candidate.hunter_ticket_id,
        )
        freshness_args = dict(
            owner_source_ticket_id=source_owner,
            owner_source_refs=(descriptor.owner_login_ref, descriptor.owner_identity_ref),
            peer_source_ticket_id=source_peer,
            peer_source_refs=(descriptor.attacker_login_ref, descriptor.attacker_identity_ref),
            hunter_refs=hunter_refs,
            verifier_refs=freshness,
            verifier_request_refs={name: refs.get(name, "") for name in (
                "owner_export", "peer_export", "wrong_object", "unauthenticated",
                "protected_object", "candidate",
            )},
            owner_persona=descriptor.owner_persona, owner_tenant=descriptor.owner_tenant,
            peer_persona=descriptor.attacker_persona, peer_tenant=descriptor.attacker_tenant,
            login_url=self.plan.login_url, identity_url=self.plan.identity_url,
            owner_export_url=control.owner_export_url,
            peer_export_url=control.peer_export_url,
            wrong_object_url=control.wrong_object_url,
            owner_object_url=control.owner_object_url,
            expectation=self.protected_access,
        )
        if self.plan.mode == "cookie_json":
            freshness_gate = self.store.require_fresh_observed_read_cookie_sessions
            freshness_args["recipe"] = self.plan.cookie_recipe
        else:
            freshness_gate = self.store.require_fresh_observed_read_sessions
        if final_status is CandidateStatus.VERIFIED:
            try:
                freshness_gate(
                    candidate.candidate_id, verifier_lease, **freshness_args,
                )
            except SessionFreshnessError as exc:
                final_status, reason = CandidateStatus.BLOCKED, f"fresh session gate: {exc}"
        run_id = self.store.record_verification(
            candidate.candidate_id, verifier_lease.owner, final_status,
            baseline_artifacts=baseline, proof_artifacts=proof,
            control_artifacts=controls, detail=reason, verifier_lease=verifier_lease,
        )
        if final_status is CandidateStatus.VERIFIED:
            freshness_gate(
                candidate.candidate_id, verifier_lease, run_id=run_id, **freshness_args,
            )
            self.store.require_verified_run(
                candidate.candidate_id, run_id, verifier_lease.ticket.id,
                baseline_artifacts=baseline, proof_artifacts=proof,
                control_artifacts=controls,
            )
