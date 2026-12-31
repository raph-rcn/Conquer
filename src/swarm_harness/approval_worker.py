"""Bounded approval mutation from accepted links, with controller-owned cleanup.

This worker has no fixture reset credential. A changed approval cannot become a
candidate until the controller attests reset and the peer reads back the same
final state. An uncertain mutation leaves its journal in flight for quarantine.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import secrets
from typing import Callable, Protocol
from uuid import NAMESPACE_URL, uuid5

from .approval_assessment import (
    ApprovalOutcome, assess_approval_attempt, cleanup_is_proven,
    wrong_approval_decision_url,
)
from .approval_contracts import ApprovalAccessExpectation
from .approval_discovery import ObservedApprovalWorkflow
from .auth_discovery import AuthPlan
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import Candidate, EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .http_executor import CapturedExchange
from .mapping import WorkflowMapper
from .policy import PolicyBlocked, PolicyEnforcer
from .storage import StoredTicket
from .workflow_capture import WorkflowRecorder


class ApprovalArtifactStore(Protocol):
    def put(self, data: bytes) -> str: ...


class ApprovalWorkerStore(Protocol):
    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool: ...
    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool: ...
    def record_workflow_capture(self, lease: Lease, capture: object) -> bool: ...
    def begin_approval_mutation(self, lease: Lease, *, approval_id: str,
                                before_ref: str, before_version: int) -> str: ...
    def close_approval_mutation(self, lease: Lease, intent_id: str, *, outcome: str,
                                tested_ref: str, after_ref: str,
                                cleanup_ref: str | None, final_ref: str,
                                final_version: int) -> None: ...
    def record_negative_proof(self, lease: Lease, *, baseline_artifacts: tuple[str, ...],
                              control_artifacts: tuple[str, ...],
                              tested_artifacts: tuple[str, ...]) -> bool: ...


@dataclass(frozen=True, slots=True)
class ApprovalCleanupReceipt:
    """Sanitized controller result; no cleanup credential or raw request header."""

    cleanup_exchange: CapturedExchange
    cleanup_ref: str
    control_final_ref: str
    control_before_ref: str | None = None

    def __post_init__(self) -> None:
        if self.cleanup_ref == self.control_final_ref:
            raise ValueError("controller cleanup needs separate reset and readback")
        if any(name.lower() == "x-local-test-control"
               for name, _ in self.cleanup_exchange.request_headers):
            raise ValueError("cleanup receipt contains the private token")


CleanupBroker = Callable[[Lease, str, int], ApprovalCleanupReceipt]


def build_approval_ticket(
    policy: EngagementPolicy, plan: AuthPlan, workflow: ObservedApprovalWorkflow,
) -> StoredTicket:
    """One non-replayable decision, derived only from accepted owner links."""

    if workflow.evidence_tier != "OBSERVED_LINK" or not workflow.source_ticket_ids:
        raise ValueError("approval decision needs an observed owner workflow")
    wrong = wrong_approval_decision_url(workflow)
    identifier = str(uuid5(
        NAMESPACE_URL,
        f"observed-approval-v1:{policy.engagement_id}:{workflow.attacker_persona}:"
        f"{workflow.decision_url}:{workflow.owner_approval_ref}",
    ))
    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=workflow.decision_url,
        persona=workflow.attacker_persona,
        hypothesis="A peer tenant can approve the owner's controlled release",
        permitted_tools=("proxied_http",),
        permitted_actions=("authenticate", "read", "approve"),
        expected_evidence=(
            "owner-observed approval link", "peer identity", "pending state",
            "wrong approval", "unauthenticated decision", "before and after release",
            "authoritative cleanup", "approval_state_freshness_v1",
        ),
        success_criterion="exact peer-caused 25-unit release and authoritative reset",
        stop_criterion="identity, state, control, policy, budget or cleanup disagreement",
        request_budget=12,
        request_allowlist=(
            ("POST", plan.login_url), ("GET", plan.identity_url),
            ("GET", workflow.status_url), ("GET", workflow.approval_url),
            ("POST", wrong), ("POST", workflow.decision_url),
        ),
        prerequisites=tuple(sorted(set(workflow.source_ticket_ids))),
        resource_locks=(
            f"account:{workflow.attacker_persona}", f"approval:{workflow.approval_id}",
        ),
        priority=9, persistent_action=True,
        idempotency_key=identifier, ticket_id=identifier,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False)


@dataclass(slots=True)
class ObservedApprovalWorker:
    policy: EngagementPolicy
    plan: AuthPlan
    workflow: ObservedApprovalWorkflow
    expectation: ApprovalAccessExpectation
    artifacts: ApprovalArtifactStore
    artifact_path: Callable[[str], str]
    store: ApprovalWorkerStore
    executor_for_lease: Callable[[Lease], ExecutorFactory]
    cleanup: CleanupBroker

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        if mission != build_approval_ticket(self.policy, self.plan, self.workflow).mission:
            raise ValueError("leased approval mission differs from observed link plan")
        if not isinstance(self.expectation, ApprovalAccessExpectation):
            raise ValueError("approval test requires explicit operator authorization intent")
        evidence: list[str] = []
        refs: dict[str, str] = {}
        serial = 0
        login = None
        intent_id: str | None = None

        def reserve(_ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            nonlocal serial
            serial += 1
            self.store.reserve_requests(lease, 1, f"approval:{lease.lease_id}:{serial}")

        def record_artifact(digest: str, length: int) -> None:
            self.store.record_artifact(
                digest, length, "application/json", self.artifact_path(digest),
                False, producer_lease=lease,
            )

        recorder = WorkflowRecorder(
            self.artifacts, WorkflowMapper(), record_artifact,
            lambda mapped: self.store.record_workflow_capture(lease, mapped),
        )

        def capture(name: str, exchange: CapturedExchange, *,
                    persona: str | None = None, session_id: str | None = None) -> CapturedExchange:
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            record_artifact(digest, len(raw))
            refs[name] = digest
            evidence.append(digest)
            if persona is not None and session_id is not None:
                mapped = recorder.record(
                    exchange, persona_id=persona,
                    tenant_id=self.workflow.attacker_tenant,
                    session_id=session_id, action_id=name,
                    source="approval_worker",
                    object_id=self.workflow.approval_id,
                )
                if mapped.evidence_hash != digest:
                    raise ValueError("workflow capture digest disagreed")
            return exchange

        adapter = BrokeredHttpAdapter(
            self.policy, reserve_request=reserve,
            executor_factory=self.executor_for_lease(lease),
        )
        try:
            password = self.plan.password_for_persona(mission.persona)
            session_id = "approval-" + secrets.token_hex(12)
            common = dict(
                session_id=session_id, expected_tenant=self.workflow.attacker_tenant,
                password=password, login_url=self.plan.login_url,
                identity_url=self.plan.identity_url,
                credential_lifetime=self.plan.credential_lifetime,
            )
            if self.plan.mode == "bearer_json":
                login = adapter.authenticate(mission, token_lifetime=self.plan.credential_lifetime,
                                             **{key: value for key, value in common.items()
                                                if key != "credential_lifetime"})
            else:
                login = adapter.authenticate_cookie_json(
                    mission, recipe=self.plan.cookie_recipe, **common,
                )
            capture("peer_login", login.login_exchange, persona=mission.persona,
                    session_id=session_id)
            identity = capture("peer_identity", login.identity_exchange,
                               persona=mission.persona, session_id=session_id)

            def peer(name: str, method: str, url: str, *, body: bytes = b"") -> CapturedExchange:
                return capture(name, adapter.request(
                    login.key, mission, method=method, url=url,
                    action="approve" if method == "POST" else "read",
                    headers={"Content-Type": "application/json"} if body else None,
                    body=body,
                ), persona=mission.persona, session_id=session_id)

            approve_body = json.dumps({"decision": "approve"}).encode()
            before = peer("approval_before", "GET", self.workflow.status_url)
            before_body = json.loads(before.response_body)
            if (before.status != 200 or not isinstance(before_body, dict)
                    or type(before_body.get("version")) is not int):
                return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                    tuple(evidence), detail="approval before-state unreadable")
            intent_id = self.store.begin_approval_mutation(
                lease, approval_id=self.workflow.approval_id,
                before_ref=refs["approval_before"], before_version=before_body["version"],
            )
            peer_detail = peer("peer_detail_control", "GET", self.workflow.approval_url)
            wrong = peer("wrong_approval_control", "POST",
                         wrong_approval_decision_url(self.workflow), body=approve_body)
            # The unauthenticated control cannot borrow the peer's brokered session.
            unauth_executor = self.executor_for_lease(lease)(
                PolicyEnforcer(self.policy), reserve,
                lambda _ticket, headers, _url: (
                    None if not any(key.lower() in {"authorization", "cookie"}
                                    for key in headers)
                    else (_ for _ in ()).throw(PolicyBlocked("unauth control had credentials"))
                ),
            )
            unauth = capture("unauthenticated_control", unauth_executor.request(
                mission, method="POST", url=self.workflow.decision_url,
                action="approve", headers={"Content-Type": "application/json"},
                body=approve_body,
            ))
            decision = peer("peer_decision_post", "POST", self.workflow.decision_url,
                            body=approve_body)
            after = peer("approval_after", "GET", self.workflow.status_url)
            assessment = assess_approval_attempt(
                self.workflow, self.expectation, peer_identity=identity, before=before,
                peer_detail_control=peer_detail, wrong_object_control=wrong,
                unauthenticated_control=unauth, decision=decision, after=after,
            )
            cleanup_ref: str | None = None
            if assessment.outcome is ApprovalOutcome.CANDIDATE:
                receipt = self.cleanup(lease, intent_id, assessment.after_version)
                cleanup_ref = receipt.cleanup_ref
                for name, ref in (("cleanup_post", receipt.cleanup_ref),
                                  ("controller_final", receipt.control_final_ref),
                                  ("controller_before", receipt.control_before_ref)):
                    if ref is None:
                        continue
                    refs[name] = ref
                    evidence.append(ref)
            final = peer("approval_final", "GET", self.workflow.status_url)
            final_body = json.loads(final.response_body)
            if (final.status != 200 or not isinstance(final_body, dict)
                    or type(final_body.get("version")) is not int):
                return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                    tuple(evidence), detail="approval final state unreadable")
            if assessment.outcome is ApprovalOutcome.CANDIDATE:
                if not cleanup_is_proven(
                    self.workflow, self.expectation, assessment,
                    cleanup=receipt.cleanup_exchange, final=final,
                ):
                    return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                        tuple(evidence), detail="approval cleanup disagreed")
                self.store.close_approval_mutation(
                    lease, intent_id, outcome="CLEANED",
                    tested_ref=refs["peer_decision_post"], after_ref=refs["approval_after"],
                    cleanup_ref=cleanup_ref, final_ref=refs["approval_final"],
                    final_version=final_body["version"],
                )
                candidate = Candidate(
                    engagement_id=self.policy.engagement_id, ticket_id=mission.ticket_id,
                    protected_effect=assessment.protected_effect or "",
                    baseline_artifacts=(refs["peer_login"], refs["peer_identity"],
                                        refs["approval_before"]),
                    proof_artifacts=(refs["peer_decision_post"], refs["approval_after"]),
                    control_artifacts=(
                        refs["peer_detail_control"], refs["wrong_approval_control"],
                        refs["unauthenticated_control"], refs["cleanup_post"],
                        refs["controller_final"], refs["approval_final"],
                        *((refs["controller_before"],) if "controller_before" in refs else ()),
                    ),
                    owner_persona=self.workflow.owner_persona,
                    attacker_persona=self.workflow.attacker_persona,
                )
                return WorkerResult(mission.ticket_id, WorkerVerdict.CANDIDATE,
                                    tuple(dict.fromkeys(evidence)),
                                    detail=assessment.reason, candidate=candidate)
            if assessment.outcome is ApprovalOutcome.CLEAN:
                self.store.close_approval_mutation(
                    lease, intent_id, outcome="NO_CHANGE",
                    tested_ref=refs["peer_decision_post"], after_ref=refs["approval_after"],
                    cleanup_ref=None, final_ref=refs["approval_final"],
                    final_version=final_body["version"],
                )
                self.store.record_negative_proof(
                    lease, baseline_artifacts=(refs["peer_identity"], refs["approval_before"]),
                    control_artifacts=(refs["peer_detail_control"],
                                       refs["wrong_approval_control"],
                                       refs["unauthenticated_control"],
                                       refs["approval_after"], refs["approval_final"]),
                    tested_artifacts=(refs["peer_decision_post"],),
                )
                return WorkerResult(mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE,
                                    tuple(dict.fromkeys(evidence)), detail=assessment.reason)
            # A decoy may be closed as NO_CHANGE, but it is not a clean denial.
            if (decision.status == 200 and after.response_body == before.response_body
                    and final.response_body == before.response_body):
                self.store.close_approval_mutation(
                    lease, intent_id, outcome="NO_CHANGE",
                    tested_ref=refs["peer_decision_post"], after_ref=refs["approval_after"],
                    cleanup_ref=None, final_ref=refs["approval_final"],
                    final_version=final_body["version"],
                )
            return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                tuple(dict.fromkeys(evidence)), detail=assessment.reason)
        except BrokeredAuthenticationError as exc:
            for index, exchange in enumerate(exc.exchanges):
                capture(f"failed_auth_{index}", exchange)
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                tuple(dict.fromkeys(evidence)), detail=str(exc))
        except (PolicyBlocked, OSError, TimeoutError, ValueError,
                json.JSONDecodeError) as exc:
            # In-flight intents deliberately remain unclosed on uncertainty.
            return WorkerResult(mission.ticket_id, WorkerVerdict.INCOMPLETE,
                                tuple(dict.fromkeys(evidence)),
                                detail=f"{type(exc).__name__}: {exc}")
        finally:
            if login is not None:
                adapter.close_session(login.key)
