"""Controller adjudication of captures from a pinned, isolated verifier worker."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from decimal import Decimal
import json
import re
from types import SimpleNamespace
from typing import Callable, Mapping

from .auth_discovery import AuthPlan, ObservedProtectedObject
from .authz_assessment import (
    ProtectedAccessExpectation, ReadOutcome, assess_cross_persona_read,
)
from .authz_verifier import ObservedReadVerifier, build_observed_read_verifier_ticket
from .authz_worker import read_control_plan
from .contracts import CandidateStatus, EngagementPolicy
from .coordination import Lease, WorkerResult, WorkerVerdict
from .coordination import DynamicCoordinator
from .isolated_coordination import DockerComposeRpcLeaseWorker, IsolationUnavailable
from .isolated_read_verifier import VERIFIER_ROLES
from .observed_json_path import (
    JsonPathOutcome, ObservedJsonPathController, _SelectedTicketStore,
    _untested_descriptor_count,
)
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, SessionFreshnessError
from .verifier_followup import ProofReadyCandidate, VerifierRegistration
from .verifier_followup import VerifierFollowupController


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(slots=True)
class IsolatedObservedReadVerifier:
    policy: EngagementPolicy
    plan: AuthPlan
    descriptors: Mapping[str, ObservedProtectedObject]
    store: PostgresStore
    artifacts: SecureArtifactStore
    artifact_path: Callable[[str], str]
    protected_access: ProtectedAccessExpectation
    rpc_worker: DockerComposeRpcLeaseWorker | None
    worker_id: str = "independent-isolated-observed-read-verifier"

    def __post_init__(self) -> None:
        if (self.plan.mode != "bearer_json"
                or not isinstance(self.protected_access, ProtectedAccessExpectation)
                or any(descriptor.candidate_href_relation != self.protected_access.href_relation
                       or descriptor.protected_kind != self.protected_access.resource_kind
                       for descriptor in self.descriptors.values())):
            raise IsolationUnavailable("Observed read verification requires pinned two-persona RPC")
        if self.rpc_worker is not None and (
                type(self.rpc_worker) is not DockerComposeRpcLeaseWorker
                or self.rpc_worker.store is not self.store
                or self.rpc_worker.plan is not self.plan):
            raise IsolationUnavailable("Verifier capture worker must be pinned RPC")

    def registration(self) -> VerifierRegistration:
        if self.rpc_worker is None:
            raise IsolationUnavailable("A pinned RPC capture worker is required for verification")
        return VerifierRegistration(
            key="observed_read_v1", worker_id=self.worker_id,
            matches=lambda candidate: candidate.hunter_ticket_id in self.descriptors,
            build_ticket=lambda candidate, ticket_id: build_observed_read_verifier_ticket(
                self.policy, self.plan, self.descriptors[candidate.hunter_ticket_id],
                candidate, ticket_id,
            ),
            execute=self.execute, authorization_basis=self.protected_access,
        )

    def _exchange(self, digest: str):
        raw = json.loads(self.artifacts.get(digest))
        if (not isinstance(raw, dict)
                or not isinstance(raw.get("method"), str)
                or not isinstance(raw.get("url"), str)
                or not isinstance(raw.get("status"), int)
                or isinstance(raw["status"], bool)):
            raise IsolationUnavailable("Verifier capture has invalid exchange metadata")
        body = base64.b64decode(raw["response_body_b64"], validate=True)
        return SimpleNamespace(
            method=raw["method"], url=raw["url"], status=raw["status"],
            response_body=body,
        )

    async def execute(self, lease: Lease, candidate: ProofReadyCandidate) -> None:
        if self.rpc_worker is None:
            raise IsolationUnavailable("Verifier cannot run without a pinned RPC worker")
        descriptor = self.descriptors[candidate.hunter_ticket_id]
        expected = build_observed_read_verifier_ticket(
            self.policy, self.plan, descriptor, candidate, lease.ticket.id,
        )
        if expected != lease.ticket:
            raise IsolationUnavailable("Verifier lease differs from exact observed route")
        self.rpc_worker.modes.admit_verifier(lease.ticket.id, descriptor, candidate)
        result = await self.rpc_worker.execute(lease)
        await asyncio.to_thread(self.finalize_capture, lease, candidate, result)

    def finalize_capture(self, lease: Lease, candidate: ProofReadyCandidate,
                         result: WorkerResult) -> None:
        """Reopen leased captures and decide proof without target network I/O."""

        descriptor = self.descriptors[candidate.hunter_ticket_id]
        try:
            detail = json.loads(result.detail)
            refs = detail["verifier_refs"]
        except (KeyError, TypeError, ValueError) as exc:
            raise IsolationUnavailable("Verifier returned no typed artifact roles") from exc
        if (not isinstance(refs, dict) or set(detail) != {"verifier_refs"}
                or any(not isinstance(key, str) or not isinstance(ref, str)
                       or _DIGEST.fullmatch(ref) is None for key, ref in refs.items())
                or len(set(refs.values())) != len(refs)
                or set(refs.values()) != set(result.evidence_ids)
                or len(result.evidence_ids) != len(refs)):
            raise IsolationUnavailable("Verifier artifact roles disagree with bounded result")
        control = read_control_plan(descriptor, self.plan.identity_url)
        final_status = CandidateStatus.BLOCKED
        reason = "isolated verifier did not capture a complete controlled proof"
        if result.verdict is WorkerVerdict.OBSERVED:
            if set(refs) != set(VERIFIER_ROLES):
                raise IsolationUnavailable("Isolated verifier omitted a required proof role")
            exchanges = {name: self._exchange(refs[name]) for name in VERIFIER_ROLES}
            assessment = assess_cross_persona_read(
                control, owner_export=exchanges["owner_export"],
                peer_identity=exchanges["peer_identity"],
                peer_own_export=exchanges["peer_export"],
                wrong_object=exchanges["wrong_object"],
                protected_object=exchanges["protected_object"],
                candidate=exchanges["candidate"],
            )
            unauth = exchanges["unauthenticated"]
            if (unauth.method, unauth.url, unauth.status) != (
                    "GET", control.owner_export_url, 401):
                final_status, reason = CandidateStatus.REJECTED, "unauthenticated control disagreed"
            elif assessment.outcome is ReadOutcome.CANDIDATE:
                final_status, reason = CandidateStatus.VERIFIED, assessment.reason
            elif assessment.outcome is ReadOutcome.CLEAN:
                final_status, reason = CandidateStatus.REJECTED, assessment.reason
            elif assessment.reason == "candidate did not return the owner's exact whole private export":
                # assess_cross_persona_read reaches this reason only after
                # owner/peer baselines and both falsifying route controls pass.
                # A 200 public preview is a falsified candidate, not an outage.
                final_status, reason = CandidateStatus.REJECTED, assessment.reason
            else:
                reason = assessment.reason
        elif result.verdict is not WorkerVerdict.BLOCKED:
            raise IsolationUnavailable("Isolated verifier did not complete its capture")

        baseline = tuple(refs[name] for name in (
            "owner_login", "owner_identity", "peer_login", "peer_identity",
            "owner_export", "peer_export",
        ) if name in refs)
        proof = (refs["candidate"],) if "candidate" in refs else ()
        controls = tuple(refs[name] for name in (
            "wrong_object", "unauthenticated", "protected_object",
        ) if name in refs)
        source = ObservedReadVerifier(
            self.policy, self.plan, self.descriptors, self.store, self.artifacts,
            self.artifact_path, self.protected_access,
        )
        source_owner, source_peer, hunter_refs = source._source_sessions(
            descriptor, candidate.hunter_ticket_id,
        )
        freshness_args = dict(
            owner_source_ticket_id=source_owner,
            owner_source_refs=(descriptor.owner_login_ref, descriptor.owner_identity_ref),
            peer_source_ticket_id=source_peer,
            peer_source_refs=(descriptor.attacker_login_ref, descriptor.attacker_identity_ref),
            hunter_refs=hunter_refs,
            verifier_refs={name: refs.get(name, "") for name in (
                "owner_login", "owner_identity", "peer_login", "peer_identity",
            )},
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
        if final_status is CandidateStatus.VERIFIED:
            try:
                self.store.require_fresh_observed_read_sessions(
                    candidate.candidate_id, lease, **freshness_args,
                )
            except SessionFreshnessError:
                final_status, reason = CandidateStatus.BLOCKED, "fresh session gate disagreed"
        run_id = self.store.record_verification(
            candidate.candidate_id, lease.owner, final_status,
            baseline_artifacts=baseline, proof_artifacts=proof,
            control_artifacts=controls, detail=reason, verifier_lease=lease,
        )
        if final_status is CandidateStatus.VERIFIED:
            self.store.require_fresh_observed_read_sessions(
                candidate.candidate_id, lease, run_id=run_id, **freshness_args,
            )
            self.store.require_verified_run(
                candidate.candidate_id, run_id, lease.ticket.id,
                baseline_artifacts=baseline, proof_artifacts=proof,
                control_artifacts=controls,
            )


@dataclass(slots=True)
class IsolatedObservedJsonPathController:
    """Use accepted JSON admissions with pinned RPC hunters and verifier."""

    store: PostgresStore
    policy: EngagementPolicy
    plan: AuthPlan
    artifacts: SecureArtifactStore
    artifact_path: Callable[[str], str]
    access_contract: ProtectedAccessExpectation
    rpc_worker: DockerComposeRpcLeaseWorker
    owner_persona: str
    owner_tenant: str
    peer_persona: str
    peer_tenant: str
    max_routes: int = 2

    async def run(self, discovery_ticket_ids: tuple[str, ...]) -> JsonPathOutcome:
        if (type(self.rpc_worker) is not DockerComposeRpcLeaseWorker
                or self.rpc_worker.store is not self.store
                or self.rpc_worker.plan is not self.plan
                or self.rpc_worker.authority.policy != self.policy
                or self.plan.mode != "bearer_json"):
            raise IsolationUnavailable("Observed proof needs one pinned Bearer RPC authority")
        # Verify the digest-pinned topology before admitting any new work.
        await asyncio.to_thread(
            self.rpc_worker.boundary.verify, rpc_worker=True,
        )
        planner = ObservedJsonPathController(
            self.store, self.policy, self.plan, self.artifacts,
            self.artifact_path, None, self.access_contract,
            owner_persona=self.owner_persona, owner_tenant=self.owner_tenant,
            peer_persona=self.peer_persona, peer_tenant=self.peer_tenant,
            max_routes=self.max_routes,
        )
        decisions, selected, descriptor_count = planner.admit_routes(discovery_ticket_ids)
        for ticket_id, descriptor in selected.items():
            self.rpc_worker.modes.admit_read(ticket_id, descriptor)
            await DynamicCoordinator(
                _SelectedTicketStore(self.store, ticket_id), self.rpc_worker,
                owner="isolated-observed-json-hunter", max_workers=1,
                max_spend_usd=Decimal("0"), lease_seconds=90,
                deadline_seconds=90, max_processed_tickets=1,
            ).run_until_idle()
        followups = ()
        if selected:
            verifier = IsolatedObservedReadVerifier(
                self.policy, self.plan, selected, self.store, self.artifacts,
                self.artifact_path, self.access_contract, self.rpc_worker,
            )
            followups = await VerifierFollowupController(
                self.store, (verifier.registration(),), lease_seconds=90,
            ).run_ready(limit=self.max_routes)
        return JsonPathOutcome(
            decisions, followups, descriptor_count,
            _untested_descriptor_count(self.store, descriptor_count, selected),
        )
