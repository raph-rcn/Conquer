"""Independent fresh-session approval proof and controlled fixture restoration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import secrets
import time
from typing import Callable, Mapping

from .approval_assessment import ApprovalOutcome, assess_approval_attempt, cleanup_is_proven, wrong_approval_decision_url
from .approval_contracts import ApprovalAccessExpectation
from .approval_discovery import ObservedApprovalWorkflow
from .approval_worker import ApprovalArtifactStore, CleanupBroker
from .auth_discovery import AuthPlan
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter
from .contracts import CandidateStatus, EngagementPolicy, MissionTicket
from .coordination import Lease
from .egress_proxy import EgressLimits, start_egress_proxy
from .http_executor import CapturedExchange
from .mapping import WorkflowMapper
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxiedHttpExecutor, ProxyTransportError
from .storage import PostgresStore, SessionFreshnessError, StoredTicket
from .verifier_followup import ProofReadyCandidate, VerifierRegistration
from .workflow_capture import WorkflowRecorder


def build_approval_verifier_ticket(
    policy: EngagementPolicy, plan: AuthPlan, workflow: ObservedApprovalWorkflow,
    candidate: ProofReadyCandidate, ticket_id: str,
) -> StoredTicket:
    if (candidate.hunter_ticket.mission.target_url != workflow.decision_url
            or candidate.owner_persona != workflow.owner_persona
            or candidate.attacker_persona != workflow.attacker_persona):
        raise ValueError("approval verifier differs from observed hunter route")
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=workflow.decision_url,
        persona=workflow.attacker_persona,
        hypothesis="Independently reproduce and restore a cross-tenant approval release",
        permitted_tools=("proxied_http",),
        permitted_actions=("authenticate", "read", "approve"),
        expected_evidence=("fresh owner and peer identities", "owner before and after",
                           "peer decision and controls", "controller reset and final state",
                           "approval_state_freshness_v1"),
        success_criterion="fresh peer causes exact release, owner confirms it, reset is proven",
        stop_criterion="identity, state, control, policy, budget or cleanup disagreement",
        request_budget=17,
        request_allowlist=(
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", workflow.approval_url), ("GET", workflow.status_url),
            ("POST", wrong_approval_decision_url(workflow)),
            ("POST", workflow.decision_url),
        ),
        prerequisites=(candidate.hunter_ticket_id,),
        resource_locks=(f"account:{workflow.owner_persona}",
                        f"account:{workflow.attacker_persona}",
                        f"approval:{workflow.approval_id}"),
        priority=10, persistent_action=True,
        idempotency_key=f"verifier:{ticket_id}", ticket_id=ticket_id,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False)


@dataclass(slots=True)
class ObservedApprovalVerifier:
    policy: EngagementPolicy
    plan: AuthPlan
    workflows: Mapping[str, ObservedApprovalWorkflow]
    store: PostgresStore
    artifacts: ApprovalArtifactStore
    artifact_path: Callable[[str], str]
    expectation: ApprovalAccessExpectation
    cleanup_for_workflow: Callable[[ObservedApprovalWorkflow], CleanupBroker]
    worker_id: str = "independent-observed-approval-verifier"

    def _source_sessions(
        self, workflow: ObservedApprovalWorkflow,
    ) -> tuple[str, str]:
        source = self.store.planning_snapshot(workflow.source_ticket_ids, limit=200)
        owner = [item.ticket_id for item in source.tickets
                 if workflow.owner_login_ref in item.result_evidence_ids
                 and workflow.owner_identity_ref in item.result_evidence_ids]
        peer = [item.ticket_id for item in source.tickets
                if workflow.attacker_login_ref in item.result_evidence_ids
                and workflow.attacker_identity_ref in item.result_evidence_ids]
        if len(owner) != 1 or len(peer) != 1:
            raise SessionFreshnessError("approval source session artifacts are ambiguous")
        return owner[0], peer[0]

    def registration(self) -> VerifierRegistration:
        return VerifierRegistration(
            key="approval_state_v1", worker_id=self.worker_id,
            matches=lambda candidate: candidate.hunter_ticket_id in self.workflows,
            build_ticket=lambda candidate, ticket_id: build_approval_verifier_ticket(
                self.policy, self.plan, self.workflows[candidate.hunter_ticket_id],
                candidate, ticket_id,
            ),
            execute=self.execute, authorization_basis=self.expectation,
        )

    def execute(self, lease: Lease, candidate: ProofReadyCandidate) -> None:
        workflow = self.workflows[candidate.hunter_ticket_id]
        mission = lease.ticket.mission
        if mission != build_approval_verifier_ticket(
            self.policy, self.plan, workflow, candidate, mission.ticket_id,
        ).mission:
            raise ValueError("approval verifier lease differs from registered plan")
        refs: dict[str, str] = {}
        serial = 0
        owner_login = peer_login = None
        intent_id: str | None = None
        status = CandidateStatus.BLOCKED
        reason = "approval proof did not reach a decision"

        def artifact(digest: str, length: int) -> None:
            self.store.record_artifact(
                digest, length, "application/json", self.artifact_path(digest),
                False, producer_lease=lease,
            )

        recorder = WorkflowRecorder(
            self.artifacts, WorkflowMapper(), artifact,
            lambda mapped: self.store.record_workflow_capture(lease, mapped),
        )

        def capture(name: str, exchange: CapturedExchange, *,
                    peer_session: str | None = None) -> CapturedExchange:
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            artifact(digest, len(raw))
            refs[name] = digest
            if peer_session is not None:
                mapped = recorder.record(
                    exchange, persona_id=workflow.attacker_persona,
                    tenant_id=workflow.attacker_tenant, session_id=peer_session,
                    action_id=name, source="approval_verifier",
                    object_id=workflow.approval_id,
                )
                if mapped.evidence_hash != digest:
                    raise ValueError("approval verifier mapping digest disagreed")
            return exchange

        parent_allow = set(mission.request_allowlist)

        def reserve(logical: MissionTicket, method: str, url: str, _action: str) -> None:
            nonlocal serial
            if ((method, url) not in parent_allow
                    or logical.engagement_id != mission.engagement_id):
                raise PolicyBlocked("logical proof request exceeds verifier admission")
            serial += 1
            self.store.reserve_requests(lease, 1, f"approval-verify:{lease.lease_id}:{serial}")

        def logical_ticket(persona: str, suffix: str,
                           allow: tuple[tuple[str, str], ...]) -> MissionTicket:
            if not set(allow).issubset(parent_allow):
                raise ValueError("logical proof route exceeds admitted verifier")
            return MissionTicket(
                engagement_id=mission.engagement_id, target_url=mission.target_url,
                persona=persona, hypothesis=mission.hypothesis,
                permitted_tools=mission.permitted_tools,
                permitted_actions=mission.permitted_actions,
                expected_evidence=mission.expected_evidence,
                success_criterion=mission.success_criterion,
                stop_criterion=mission.stop_criterion,
                request_budget=mission.request_budget,
                request_allowlist=allow, persistent_action=True,
                ticket_id=mission.ticket_id + "-" + suffix,
            )

        owner_ticket = logical_ticket(workflow.owner_persona, "owner", (
            ("POST", self.plan.login_url), ("GET", self.plan.identity_url),
            ("GET", workflow.approval_url),
        ))
        peer_ticket = logical_ticket(workflow.attacker_persona, "peer", (
            ("POST", self.plan.login_url), ("GET", self.plan.identity_url),
            ("GET", workflow.status_url), ("GET", workflow.approval_url),
            ("POST", wrong_approval_decision_url(workflow)),
            ("POST", workflow.decision_url),
        ))
        unauth_ticket = logical_ticket("unauthenticated", "unauth", (
            ("POST", workflow.decision_url),
        ))
        rate = self.policy.max_requests_per_second or 100.0
        burst = self.policy.max_request_burst or mission.request_budget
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
            remaining = lease.expires_at_monotonic - time.monotonic()
            if remaining <= 0:
                raise PolicyBlocked("approval verifier lease expired before egress grant")
            now = datetime.now(timezone.utc)
            expires_at = now + timedelta(seconds=remaining)
            if self.policy.ends_at is not None:
                expires_at = min(expires_at, self.policy.ends_at)
            if expires_at <= now:
                raise PolicyBlocked("approval verifier window ended")
            token = proxy.issue_grant(mission, lease_id=lease.lease_id,
                                      expires_at=expires_at)

            def grant_for(logical: MissionTicket) -> str:
                if (logical.ticket_id not in {owner_ticket.ticket_id,
                                              peer_ticket.ticket_id,
                                              unauth_ticket.ticket_id}
                        or not set(logical.request_allowlist).issubset(parent_allow)
                        or logical.engagement_id != mission.engagement_id):
                    raise PolicyBlocked("logical approval proof exceeds durable lease")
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
                session_id = "approval-verify-" + secrets.token_hex(12)
                if self.plan.mode == "bearer_json":
                    login = adapter.authenticate(
                        ticket, session_id=session_id, expected_tenant=tenant,
                        password=password, login_url=self.plan.login_url,
                        identity_url=self.plan.identity_url,
                        token_lifetime=self.plan.credential_lifetime,
                    )
                else:
                    login = adapter.authenticate_cookie_json(
                        ticket, session_id=session_id, expected_tenant=tenant,
                        password=password, login_url=self.plan.login_url,
                        identity_url=self.plan.identity_url,
                        credential_lifetime=self.plan.credential_lifetime,
                        recipe=self.plan.cookie_recipe,
                    )
                capture(prefix + "_login", login.login_exchange)
                capture(prefix + "_identity", login.identity_exchange)
                return login, session_id

            try:
                owner_login, _ = authenticate(
                    owner_adapter, owner_ticket, workflow.owner_persona,
                    workflow.owner_tenant, "owner",
                )
                peer_login, peer_session = authenticate(
                    peer_adapter, peer_ticket, workflow.attacker_persona,
                    workflow.attacker_tenant, "peer",
                )

                def owner(name: str) -> CapturedExchange:
                    return capture(name, owner_adapter.request(
                        owner_login.key, owner_ticket, method="GET",
                        url=workflow.approval_url, action="read",
                    ))

                def peer(name: str, method: str, url: str,
                         *, body: bytes = b"") -> CapturedExchange:
                    return capture(name, peer_adapter.request(
                        peer_login.key, peer_ticket, method=method, url=url,
                        action="approve" if method == "POST" else "read",
                        headers={"Content-Type": "application/json"} if body else None,
                        body=body,
                    ), peer_session=peer_session)

                owner_before = owner("owner_before_detail")
                before = peer("approval_before", "GET", workflow.status_url)
                before_body = json.loads(before.response_body)
                if (before.status != 200 or not isinstance(before_body, dict)
                        or type(before_body.get("version")) is not int):
                    raise ValueError("fresh approval before-state unreadable")
                intent_id = self.store.begin_approval_mutation(
                    lease, approval_id=workflow.approval_id,
                    before_ref=refs["approval_before"],
                    before_version=before_body["version"],
                )
                body = json.dumps({"decision": "approve"}).encode()
                peer_detail = peer("peer_detail_control", "GET", workflow.approval_url)
                wrong = peer("wrong_approval_control", "POST",
                             wrong_approval_decision_url(workflow), body=body)
                unauthenticated = capture("unauthenticated_control", unauth.request(
                    unauth_ticket, method="POST", url=workflow.decision_url,
                    action="approve", headers={"Content-Type": "application/json"},
                    body=body,
                ))
                decision = peer("peer_decision_post", "POST", workflow.decision_url,
                                body=body)
                after = peer("approval_after", "GET", workflow.status_url)
                owner_after = owner("owner_after_detail")
                assessment = assess_approval_attempt(
                    workflow, self.expectation,
                    peer_identity=peer_login.identity_exchange,
                    before=before, peer_detail_control=peer_detail,
                    wrong_object_control=wrong,
                    unauthenticated_control=unauthenticated,
                    decision=decision, after=after,
                )
                after_owner_body = json.loads(owner_after.response_body)
                owner_supports = (
                    owner_before.status == 200 and owner_after.status == 200
                    and isinstance(after_owner_body, dict)
                    and after_owner_body.get("id") == workflow.approval_id
                    and after_owner_body.get("owner") == workflow.owner_persona
                    and after_owner_body.get("tenant") == workflow.owner_tenant
                    and after_owner_body.get("state") == "approved"
                    and after_owner_body.get("version") == assessment.after_version
                    and after_owner_body.get("released_units") ==
                    self.expectation.protected_effect_units
                    and after_owner_body.get("approved_by") == workflow.attacker_persona
                )
                receipt = None
                if assessment.outcome is ApprovalOutcome.CANDIDATE:
                    receipt = self.cleanup_for_workflow(workflow)(
                        lease, intent_id, assessment.after_version,
                    )
                    refs["cleanup_post"] = receipt.cleanup_ref
                    refs["controller_final"] = receipt.control_final_ref
                    if receipt.control_before_ref is not None:
                        refs["controller_before"] = receipt.control_before_ref
                final = peer("approval_final", "GET", workflow.status_url)
                owner_final = owner("owner_final_detail")
                final_body = json.loads(final.response_body)
                if (final.status != 200 or not isinstance(final_body, dict)
                        or type(final_body.get("version")) is not int):
                    raise ValueError("fresh approval final state unreadable")
                if assessment.outcome is ApprovalOutcome.CANDIDATE:
                    if not (owner_supports and cleanup_is_proven(
                        workflow, self.expectation, assessment,
                        cleanup=receipt.cleanup_exchange, final=final,
                    )):
                        raise ValueError("owner effect or controller cleanup disagreed")
                    final_owner_body = json.loads(owner_final.response_body)
                    if (owner_final.status != 200 or not isinstance(final_owner_body, dict)
                            or final_owner_body.get("id") != workflow.approval_id
                            or final_owner_body.get("state") != "pending"
                            or final_owner_body.get("version") != assessment.after_version + 1
                            or final_owner_body.get("released_units") != 0
                            or final_owner_body.get("approved_by") is not None):
                        raise ValueError("owner final readback did not confirm reset")
                    self.store.close_approval_mutation(
                        lease, intent_id, outcome="CLEANED",
                        tested_ref=refs["peer_decision_post"],
                        after_ref=refs["approval_after"],
                        cleanup_ref=refs["cleanup_post"],
                        final_ref=refs["approval_final"],
                        final_version=final_body["version"],
                    )
                    owner_source, peer_source = self._source_sessions(workflow)
                    self.store.require_fresh_approval_sessions(
                        lease, owner_identity_ref=refs["owner_identity"],
                        peer_identity_ref=refs["peer_identity"],
                        owner_login_ref=refs["owner_login"],
                        peer_login_ref=refs["peer_login"],
                        hunter_peer_login_ref=candidate.baseline_artifacts[0],
                        hunter_peer_identity_ref=candidate.baseline_artifacts[1],
                        owner_before_ref=refs["owner_before_detail"],
                        owner_after_ref=refs["owner_after_detail"],
                        owner_final_ref=refs["owner_final_detail"],
                        peer_before_ref=refs["approval_before"],
                        peer_after_ref=refs["approval_after"],
                        peer_final_ref=refs["approval_final"],
                        control_refs={name: refs[name] for name in (
                            "peer_detail_control", "wrong_approval_control",
                            "unauthenticated_control", "cleanup_post",
                            "controller_final", "controller_before",
                        ) if name in refs},
                        cleanup_intent_id=intent_id,
                        contract_hash=self.expectation.sha256,
                        owner_source_ticket_id=owner_source,
                        peer_source_ticket_id=peer_source,
                        owner_source_refs=(workflow.owner_login_ref,
                                           workflow.owner_identity_ref),
                        peer_source_refs=(workflow.attacker_login_ref,
                                          workflow.attacker_identity_ref),
                        login_url=self.plan.login_url,
                        identity_url=self.plan.identity_url,
                        approval_url=workflow.approval_url,
                        status_url=workflow.status_url,
                        decision_url=workflow.decision_url,
                        expectation=self.expectation,
                        auth_mode=self.plan.mode,
                        cookie_recipe=self.plan.cookie_recipe,
                    )
                    status, reason = CandidateStatus.VERIFIED, assessment.reason
                elif assessment.outcome is ApprovalOutcome.CLEAN:
                    self.store.close_approval_mutation(
                        lease, intent_id, outcome="NO_CHANGE",
                        tested_ref=refs["peer_decision_post"],
                        after_ref=refs["approval_after"],
                        cleanup_ref=None, final_ref=refs["approval_final"],
                        final_version=final_body["version"],
                    )
                    status, reason = CandidateStatus.REJECTED, assessment.reason
                else:
                    if (decision.status == 200 and after.response_body == before.response_body
                            and final.response_body == before.response_body):
                        self.store.close_approval_mutation(
                            lease, intent_id, outcome="NO_CHANGE",
                            tested_ref=refs["peer_decision_post"],
                            after_ref=refs["approval_after"],
                            cleanup_ref=None, final_ref=refs["approval_final"],
                            final_version=final_body["version"],
                        )
                    status, reason = CandidateStatus.REJECTED, assessment.reason
            except BrokeredAuthenticationError as exc:
                for index, exchange in enumerate(exc.exchanges):
                    capture(f"failed_auth_{index}", exchange)
                status, reason = CandidateStatus.BLOCKED, str(exc)
            except (PolicyBlocked, ProxyTransportError, OSError, TimeoutError,
                    ValueError, json.JSONDecodeError, SessionFreshnessError) as exc:
                status, reason = CandidateStatus.BLOCKED, f"{type(exc).__name__}: {exc}"
            finally:
                if owner_login is not None:
                    owner_adapter.close_session(owner_login.key)
                if peer_login is not None:
                    peer_adapter.close_session(peer_login.key)
                proxy.revoke_grant(token)

        baseline = tuple(refs[name] for name in (
            "owner_login", "owner_identity", "peer_login", "peer_identity",
            "owner_before_detail", "approval_before",
        ) if name in refs)
        proof = tuple(refs[name] for name in (
            "peer_decision_post", "owner_after_detail", "approval_after",
        ) if name in refs)
        controls = tuple(refs[name] for name in (
            "peer_detail_control", "wrong_approval_control", "unauthenticated_control",
            "controller_before", "cleanup_post", "controller_final",
            "owner_final_detail", "approval_final",
        ) if name in refs)
        run_id = self.store.record_verification(
            candidate.candidate_id, lease.owner, status,
            baseline_artifacts=baseline, proof_artifacts=proof,
            control_artifacts=controls, detail=reason, verifier_lease=lease,
        )
        if status is CandidateStatus.VERIFIED:
            self.store.require_verified_run(
                candidate.candidate_id, run_id, lease.ticket.id,
                baseline_artifacts=baseline, proof_artifacts=proof,
                control_artifacts=controls,
            )
