"""Durable controller follow-up; no worker can verify its own assertion."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import time
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import FailureDisposition, WorkerResult, WorkerVerdict
from swarm_harness.storage import PostgresStore, StoredTicket, migrate
from swarm_harness.verifier_followup import (
    FollowupState, VerifierFollowupController, VerifierRegistration,
)


@pytest.fixture
def store():
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"test_{uuid4().hex}"
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    instance = PostgresStore(dsn, engagement_id, schema)
    instance.admit_engagement(EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("alice", "bob"),
        allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.0/8",),
        max_requests=20,
        max_concurrency=2,
    ))
    try:
        yield instance
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def _hunt_ticket(store: PostgresStore, *, path: str = "/foreign") -> StoredTicket:
    target = "http://127.0.0.1:12345" + path
    return StoredTicket.from_mission(MissionTicket(
        engagement_id=store.engagement_id, target_url=target, persona="bob",
        hypothesis="Bob may read Alice's private object", permitted_tools=("http",),
        permitted_actions=("read",), expected_evidence=("raw_http", "controls"),
        success_criterion="exact protected effect", stop_criterion="control disagreement",
        request_budget=3, request_allowlist=(("GET", target),),
    ))


def _artifact(store: PostgresStore, tmp_path: Path, label: str, lease) -> str:
    raw = ("captured: " + label).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = tmp_path / digest
    path.write_bytes(raw)
    store.record_artifact(
        digest, len(raw), "application/octet-stream", str(path), True,
        producer_lease=lease,
    )
    return digest


async def _candidate(
    store: PostgresStore, tmp_path: Path, *, proof_ready: bool = True,
) -> Candidate:
    hunt = _hunt_ticket(store)
    store.admit_ticket(hunt)
    lease = await store.try_lease(hunt.id, "hunter", 10)
    assert lease is not None
    proof = _artifact(store, tmp_path, "candidate effect", lease)
    baseline = _artifact(store, tmp_path, "owner baseline", lease) if proof_ready else None
    control = _artifact(store, tmp_path, "wrong object control", lease) if proof_ready else None
    refs = tuple(item for item in (proof, baseline, control) if item)
    candidate = Candidate(
        engagement_id=store.engagement_id, ticket_id=hunt.id,
        protected_effect="Bob read a controlled Alice canary",
        proof_artifacts=(proof,),
        baseline_artifacts=(baseline,) if baseline else (),
        control_artifacts=(control,) if control else (),
        owner_persona="alice", attacker_persona="bob",
    )
    await store.record_result(lease, WorkerResult(
        hunt.id, WorkerVerdict.CANDIDATE, evidence_ids=refs, candidate=candidate,
    ))
    return candidate


def _registration(store: PostgresStore, executor):
    def build(candidate, ticket_id: str) -> StoredTicket:
        hunter = candidate.hunter_ticket.mission
        return StoredTicket.from_mission(MissionTicket(
            engagement_id=store.engagement_id,
            target_url=hunter.target_url, persona=candidate.attacker_persona,
            hypothesis="Independent cross-tenant read control sequence",
            permitted_tools=("http",), permitted_actions=("read",),
            expected_evidence=("raw_http", "controls"),
            success_criterion="fresh controlled proof", stop_criterion="control disagreement",
            request_budget=3, request_allowlist=(("GET", hunter.target_url),),
            prerequisites=(candidate.hunter_ticket_id,),
            idempotency_key=f"verifier:{ticket_id}",
            ticket_id=ticket_id,
        ))

    return VerifierRegistration(
        key="cross_tenant_read_v1", worker_id="independent-verifier",
        matches=lambda candidate: candidate.owner_persona == "alice"
        and candidate.attacker_persona == "bob",
        build_ticket=build, execute=executor,
    )


def test_auto_admits_and_dispatches_rejected_candidate_without_duplicate(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))
    calls = []

    async def verify(lease, pending) -> None:
        calls.append((lease.owner, pending.candidate_id))
        assert lease.owner == "independent-verifier"
        store.record_verification(
            pending.candidate_id, lease.owner, CandidateStatus.REJECTED,
            baseline_artifacts=(), proof_artifacts=(), control_artifacts=(),
            detail="fresh controlled request did not reproduce the protected effect",
            verifier_lease=lease,
        )

    controller = VerifierFollowupController(store, (_registration(store, verify),))
    outcome = asyncio.run(controller.run_ready())
    assert len(outcome) == 1
    assert outcome[0].state is FollowupState.REJECTED
    assert outcome[0].newly_admitted
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.REJECTED
    assert store.ticket_status(outcome[0].verifier_ticket_id) is TicketStatus.REJECTED
    descendant = StoredTicket.from_mission(MissionTicket(
        engagement_id=store.engagement_id,
        target_url="http://127.0.0.1:12345/foreign", persona="bob",
        hypothesis="Follow a proven effect only", permitted_tools=("http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="downstream proof", stop_criterion="verifier rejection",
        request_budget=1,
        request_allowlist=(("GET", "http://127.0.0.1:12345/foreign"),),
        prerequisites=(outcome[0].verifier_ticket_id,),
    ))
    store.admit_ticket(descendant)
    assert asyncio.run(store.try_lease(descendant.id, "independent-followup", 10)) is None
    assert calls == [("independent-verifier", candidate.candidate_id)]
    assert asyncio.run(controller.run_ready()) == ()
    assert len([e for e in store.events() if e["event_type"] == "VERIFIER_TICKET_ADMITTED"]) == 1


def test_auto_followup_keeps_unready_candidate_and_crash_incomplete(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path, proof_ready=False))
    controller = VerifierFollowupController(store, (_registration(store, lambda *_: None),))
    assert asyncio.run(controller.run_ready()) == ()
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.CANDIDATE


def test_verifier_crash_does_not_promote_candidate(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))

    async def crash(_lease, _pending) -> None:
        raise RuntimeError("verifier crashed after admission")

    controller = VerifierFollowupController(store, (_registration(store, crash),))
    outcome = asyncio.run(controller.run_ready())
    assert len(outcome) == 1
    assert outcome[0].state is FollowupState.INCOMPLETE
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION
    assert store.ticket_status(outcome[0].verifier_ticket_id) is TicketStatus.INCOMPLETE
    assert asyncio.run(controller.run_ready())[0].state is FollowupState.DEFERRED


def test_restart_dispatches_an_existing_assignment(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))
    called = []

    def reject(lease, pending) -> None:
        called.append(pending.candidate_id)
        store.record_verification(
            pending.candidate_id, lease.owner, CandidateStatus.REJECTED,
            baseline_artifacts=(), proof_artifacts=(), control_artifacts=(),
            detail="fresh independent control did not reproduce",
            verifier_lease=lease,
        )

    registration = _registration(store, reject)
    controller = VerifierFollowupController(store, (registration,))
    pending = store.list_candidates_ready_for_verification()[0]
    planned = controller._plan(pending)
    assert planned is not None
    _, ticket = planned
    assert store.admit_verifier_ticket(candidate.candidate_id, ticket, registration.worker_id)
    restarted = VerifierFollowupController(store, (registration,))
    outcome = asyncio.run(restarted.run_ready())
    assert outcome[0].state is FollowupState.REJECTED
    assert not outcome[0].newly_admitted
    assert called == [candidate.candidate_id]


def test_changed_registered_plan_after_restart_is_not_executed(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))
    valid = _registration(store, lambda *_: None)
    controller = VerifierFollowupController(store, (valid,))
    planned = controller._plan(store.list_candidates_ready_for_verification()[0])
    assert planned is not None
    _, ticket = planned
    store.admit_verifier_ticket(candidate.candidate_id, ticket, valid.worker_id)
    called = []

    def changed(pending, ticket_id):
        original = valid.build_ticket(pending, ticket_id)
        return replace(original, mission=replace(
            original.mission, hypothesis="silently changed verifier plan",
        ))

    stale = VerifierRegistration(
        valid.key, valid.worker_id, valid.matches, changed,
        lambda *_: called.append("executed"),
    )
    outcome = asyncio.run(VerifierFollowupController(store, (stale,)).run_ready())
    assert outcome[0].state is FollowupState.INCOMPLETE
    assert called == []
    assert store.ticket_status(ticket.id) is TicketStatus.INCOMPLETE
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION


def test_deferred_candidate_does_not_starve_independent_proof(
    store: PostgresStore, tmp_path: Path,
) -> None:
    first = asyncio.run(_candidate(store, tmp_path))
    second = asyncio.run(_candidate(store, tmp_path))
    assert first.candidate_id != second.candidate_id

    def reject(lease, pending) -> None:
        store.record_verification(
            pending.candidate_id, lease.owner, CandidateStatus.REJECTED,
            baseline_artifacts=(), proof_artifacts=(), control_artifacts=(),
            detail="independent controls did not reproduce",
            verifier_lease=lease,
        )

    registration = _registration(store, reject)
    controller = VerifierFollowupController(store, (registration,))
    pending = store.list_candidates_ready_for_verification()
    assert len(pending) == 2
    planned = controller._plan(pending[0])
    assert planned is not None
    _, ticket = planned
    store.admit_verifier_ticket(pending[0].candidate_id, ticket, registration.worker_id)
    lease = asyncio.run(store.try_lease(ticket.id, registration.worker_id, 10))
    assert lease is not None
    asyncio.run(store.record_failure(
        lease, FailureDisposition.INCOMPLETE, "controlled verifier fault",
    ))
    outcome = asyncio.run(controller.run_ready(limit=1))
    assert [item.state for item in outcome] == [FollowupState.DEFERRED, FollowupState.REJECTED]
    assert store.candidate_status(pending[1].candidate_id) is CandidateStatus.REJECTED


def test_policy_denied_verifier_plan_stays_pending(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))
    valid = _registration(store, lambda *_: None)

    def outside_scope(pending, ticket_id):
        original = valid.build_ticket(pending, ticket_id)
        return StoredTicket.from_mission(replace(
            original.mission,
            request_allowlist=(("GET", "http://outside.invalid/secret"),),
        ))

    denied = VerifierRegistration(
        valid.key, valid.worker_id, valid.matches, outside_scope, valid.execute,
    )
    outcome = asyncio.run(VerifierFollowupController(store, (denied,)).run_ready())
    assert outcome[0].state is FollowupState.DEFERRED
    assert "outside engagement scope" in outcome[0].reason
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION
    assert not [e for e in store.events() if e["event_type"] == "VERIFIER_TICKET_ADMITTED"]


def test_verifier_timeout_cannot_promote_candidate(
    store: PostgresStore, tmp_path: Path,
) -> None:
    candidate = asyncio.run(_candidate(store, tmp_path))

    def slow(_lease, _pending) -> None:
        time.sleep(0.15)

    valid = _registration(store, slow)

    def short_ticket(pending, ticket_id):
        original = valid.build_ticket(pending, ticket_id)
        return replace(original, timeout_seconds=0.03)

    bounded = VerifierRegistration(
        valid.key, valid.worker_id, valid.matches, short_ticket, valid.execute,
    )
    outcome = asyncio.run(VerifierFollowupController(store, (bounded,)).run_ready())
    assert outcome[0].state is FollowupState.INCOMPLETE
    assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION
    assert store.ticket_status(outcome[0].verifier_ticket_id) is TicketStatus.INCOMPLETE


def test_hunter_cannot_be_registered_as_its_own_verifier(
    store: PostgresStore, tmp_path: Path,
) -> None:
    asyncio.run(_candidate(store, tmp_path))
    valid = _registration(store, lambda *_: None)
    bad = VerifierRegistration(
        key=valid.key, worker_id="hunter", matches=valid.matches,
        build_ticket=valid.build_ticket, execute=valid.execute,
    )
    outcome = asyncio.run(VerifierFollowupController(store, (bad,)).run_ready())
    assert outcome[0].state is FollowupState.DEFERRED
    assert "verifier plan rejected" in outcome[0].reason
    assert not [e for e in store.events() if e["event_type"] == "VERIFIER_TICKET_ADMITTED"]


def test_bad_plan_does_not_starve_next_candidate(
    store: PostgresStore, tmp_path: Path,
) -> None:
    first = asyncio.run(_candidate(store, tmp_path))
    second = asyncio.run(_candidate(store, tmp_path))
    pending = store.list_candidates_ready_for_verification()
    assert {first.candidate_id, second.candidate_id} == {item.candidate_id for item in pending}
    bad_id = pending[0].candidate_id

    def reject(lease, item) -> None:
        store.record_verification(
            item.candidate_id, lease.owner, CandidateStatus.REJECTED,
            baseline_artifacts=(), proof_artifacts=(), control_artifacts=(),
            detail="independent controls did not reproduce", verifier_lease=lease,
        )

    valid = _registration(store, reject)

    def build(item, ticket_id):
        if item.candidate_id == bad_id:
            raise ValueError("controlled malformed verifier plan")
        return valid.build_ticket(item, ticket_id)

    mixed = VerifierRegistration(
        valid.key, valid.worker_id, valid.matches, build, valid.execute,
    )
    outcome = asyncio.run(VerifierFollowupController(store, (mixed,)).run_ready())
    assert [item.state for item in outcome] == [FollowupState.DEFERRED, FollowupState.REJECTED]
    assert store.candidate_status(bad_id) is CandidateStatus.NEEDS_VERIFICATION
    assert store.candidate_status(pending[1].candidate_id) is CandidateStatus.REJECTED
