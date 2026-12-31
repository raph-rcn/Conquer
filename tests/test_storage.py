"""PostgreSQL integration checks for durable policy and coordination state.

Run with TEST_DATABASE_URL against a disposable PostgreSQL database. Each test
uses a fresh schema and drops it on exit.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import time
from threading import Barrier
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, Observation, TicketStatus
from swarm_harness.coordination import (FailureDisposition, HelpRequest, SpecialistRegistration,
                                        WorkerResult, WorkerVerdict)
from swarm_harness.decision_engine import (DecisionState, EvidenceOpportunity,
                                           EvidenceTier, OpportunityKind, WorkDecision)
from swarm_harness.policy import PolicyBlocked
from swarm_harness.storage import BudgetExceeded, PostgresStore, StaleLeaseError, StoredTicket, migrate


@pytest.fixture
def store():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"test_{uuid4().hex}"
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    instance = PostgresStore(dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("alice", "bob"),
        allowed_actions=("read", "write"),
        allowed_ip_networks=("127.0.0.0/8",),
        max_requests=5,
        max_model_cost_usd=1.0,
        max_concurrency=2,
        allow_mutations=True,
    )
    assert instance.admit_engagement(policy)
    assert not instance.admit_engagement(policy)
    migrate(dsn, schema)  # Incremental migration is safe on a populated schema.
    try:
        yield instance
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def ticket(store: PostgresStore, *, path: str = "/api/projects/project-a", persona: str = "bob",
           prerequisites: tuple[str, ...] = (), locks: tuple[str, ...] = (),
           persistent: bool = False, budget: int = 3) -> MissionTicket:
    url = f"http://127.0.0.1:12345{path}"
    return MissionTicket(
        engagement_id=store.engagement_id, target_url=url, persona=persona,
        hypothesis="Cross-tenant authorization boundary", permitted_tools=("http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="foreign canary bytes received", stop_criterion="controls disagree",
        request_budget=budget, request_allowlist=(("GET", url),),
        prerequisites=prerequisites, resource_locks=locks, persistent_action=persistent,
    )


def artifact(store: PostgresStore, directory: Path, label: str, *, producer_lease=None) -> str:
    raw = json.dumps({"controlled_capture": label}, sort_keys=True).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = directory / digest
    path.write_bytes(raw)
    store.record_artifact(digest, len(raw), "application/json", str(path), True,
                          producer_lease=producer_lease)
    return digest


def test_atomic_claim_locks_budget_and_events(store: PostgresStore, tmp_path: Path) -> None:
    first = StoredTicket.from_mission(ticket(store, locks=("account:bob",)))
    second = StoredTicket.from_mission(ticket(store, path="/api/projects/project-b", locks=("account:bob",)))
    assert store.admit_ticket(first)
    assert not store.admit_ticket(first)
    assert store.admit_ticket(second)
    with pytest.raises(PolicyBlocked):
        store.admit_ticket(StoredTicket.from_mission(MissionTicket(
            engagement_id=store.engagement_id, target_url="http://outside.example/",
            persona="bob", hypothesis="invalid", permitted_tools=("http",),
            permitted_actions=("read",), expected_evidence=("raw_http",),
            success_criterion="effect", stop_criterion="blocked", request_budget=1,
        )))

    async def run() -> None:
        lease = await store.try_lease(first.id, "worker-1", 10)
        assert lease is not None and lease.attempt == 1
        assert await store.heartbeat(lease, 10)
        assert await store.try_lease(second.id, "worker-2", 10) is None
        assert store.reserve_requests(lease, 1, "request-1")
        assert not store.reserve_requests(lease, 1, "request-1")
        with pytest.raises(ValueError):
            store.reserve_requests(lease, 2, "request-1")
        assert store.request_usage() == (1, 5)
        with pytest.raises(BudgetExceeded):
            store.reserve_requests(lease, 3, "too-many-for-ticket")
        baseline = artifact(store, tmp_path, "valid own-object baseline", producer_lease=lease)
        control = artifact(store, tmp_path, "deliberately wrong object control", producer_lease=lease)
        tested = artifact(store, tmp_path, "cross-tenant test denied", producer_lease=lease)
        with pytest.raises(ValueError, match="TESTED_NEGATIVE"):
            await store.record_result(lease, WorkerResult(first.id, WorkerVerdict.TESTED_NEGATIVE,
                                                          evidence_ids=(tested,)))
        assert store.ticket_status(first.id) is TicketStatus.LEASED
        assert store.record_negative_proof(
            lease, baseline_artifacts=(baseline,), control_artifacts=(control,),
            tested_artifacts=(tested,),
        )
        negative = WorkerResult(first.id, WorkerVerdict.TESTED_NEGATIVE,
                                evidence_ids=(baseline, control, tested))
        await store.record_result(lease, negative)
        assert store.ticket_status(first.id) is TicketStatus.CLEAN
        await store.record_result(lease, negative)  # Idempotent committed result.
        with pytest.raises(StaleLeaseError):
            await store.record_result(lease, WorkerResult(first.id, WorkerVerdict.TESTED_NEGATIVE,
                                                          evidence_ids=(baseline, control, tested), detail="changed"))
        assert store.reserve_controller_requests(2, "verifier-1", "independent verification")
        assert not store.reserve_controller_requests(2, "verifier-1", "independent verification")
        assert store.request_usage() == (3, 5)
        with pytest.raises(BudgetExceeded):
            store.reserve_controller_requests(3, "verifier-over-budget", "independent verification")
        next_lease = await store.try_lease(second.id, "worker-2", 10)
        assert next_lease is not None
        await store.record_result(next_lease, WorkerResult(second.id, WorkerVerdict.BLOCKED,
                                                           detail="controlled stop"))

    asyncio.run(run())
    kinds = [event["event_type"] for event in store.events()]
    assert kinds.count("LEASE_ACQUIRED") == 2
    assert "REQUESTS_RESERVED" in kinds and "WORKER_RESULT" in kinds
    assert "CONTROLLER_REQUESTS_RESERVED" in kinds


def test_dynamic_child_admission_records_lease_bound_source_and_rolls_back(
    store: PostgresStore, tmp_path: Path,
) -> None:
    parent = StoredTicket.from_mission(ticket(store))
    child = StoredTicket.from_mission(ticket(
        store, path="/api/projects/project-b", prerequisites=(parent.id,),
    ))
    assert store.admit_ticket(parent)

    async def scenario() -> None:
        lease = await store.try_lease(parent.id, "mapper", 10)
        assert lease is not None
        forged = "f" * 64
        with pytest.raises(ValueError, match="artifact is not recorded"):
            await store.record_result(lease, WorkerResult(
                parent.id, WorkerVerdict.OBSERVED,
                evidence_ids=(forged,), new_tickets=(child,),
            ))
        assert store.ticket_status(parent.id) is TicketStatus.LEASED
        with pytest.raises(KeyError):
            store.ticket_status(child.id)

        unrelated = StoredTicket.from_mission(ticket(store, path="/api/projects/unrelated"))
        store.admit_ticket(unrelated)
        unrelated_lease = await store.try_lease(unrelated.id, "other-worker", 10)
        assert unrelated_lease is not None
        unrelated_source = artifact(store, tmp_path, "other lease capture", producer_lease=unrelated_lease)
        with pytest.raises(ValueError, match="not produced under this lease"):
            await store.record_result(lease, WorkerResult(
                parent.id, WorkerVerdict.OBSERVED,
                evidence_ids=(unrelated_source,), new_tickets=(child,),
            ))
        assert store.ticket_status(parent.id) is TicketStatus.LEASED
        with pytest.raises(KeyError):
            store.ticket_status(child.id)
        await store.record_result(unrelated_lease, WorkerResult(
            unrelated.id, WorkerVerdict.BLOCKED, detail="unrelated boundary",
        ))

        source = artifact(store, tmp_path, "observed project mapping", producer_lease=lease)
        result = WorkerResult(
            parent.id, WorkerVerdict.OBSERVED,
            evidence_ids=(source,), new_tickets=(child,),
        )
        await store.record_result(lease, result)
        await store.record_result(lease, result)  # Exact terminal replay is idempotent.
        assert store.ticket_status(parent.id) is TicketStatus.OBSERVED
        assert store.ticket_status(child.id) is TicketStatus.READY
        child_lease = await store.try_lease(child.id, "hunter", 10)
        assert child_lease is not None
        await store.record_result(child_lease, WorkerResult(
            child.id, WorkerVerdict.BLOCKED, detail="bounded controlled stop",
        ))

        other_parent = StoredTicket.from_mission(ticket(store, path="/api/projects/other"))
        preadmitted = StoredTicket.from_mission(ticket(store, path="/api/projects/already"))
        store.admit_ticket(other_parent)
        store.admit_ticket(preadmitted)
        other_lease = await store.try_lease(other_parent.id, "mapper-2", 10)
        assert other_lease is not None
        other_source = artifact(store, tmp_path, "another observed mapping", producer_lease=other_lease)
        with pytest.raises(ValueError, match="dynamic child already admitted"):
            await store.record_result(other_lease, WorkerResult(
                other_parent.id, WorkerVerdict.OBSERVED,
                evidence_ids=(other_source,), new_tickets=(preadmitted,),
            ))
        assert store.ticket_status(other_parent.id) is TicketStatus.LEASED
        await store.record_result(other_lease, WorkerResult(
            other_parent.id, WorkerVerdict.OBSERVED, evidence_ids=(other_source,),
        ))

        helper_parent = StoredTicket.from_mission(ticket(store, path="/api/projects/helper"))
        store.admit_ticket(helper_parent)
        helper_lease = await store.try_lease(helper_parent.id, "mapper-3", 10)
        assert helper_lease is not None
        help_source = artifact(store, tmp_path, "specialist review source", producer_lease=helper_lease)
        await store.record_result(helper_lease, WorkerResult(
            helper_parent.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(helper_parent.id, "authz", "Review this captured role boundary", (help_source,)),),
        ))
        declines = [event for event in store.events() if event["event_type"] == "HELP_REQUEST_DECLINED"]
        assert declines[-1]["payload"]["reason"] == "unregistered specialist"

        admissions = [event for event in store.events() if event["event_type"] == "TICKET_ADMITTED"]
        by_ticket = {event["ticket_id"]: event["payload"] for event in admissions}
        assert by_ticket[child.id]["proposer_ticket_id"] == parent.id
        assert by_ticket[child.id]["source_evidence_ids"] == [source]
        assert "proposer_ticket_id" not in by_ticket[preadmitted.id]
        assert sum(event["ticket_id"] == child.id for event in admissions) == 1
        pages = []
        cursor = 0
        while page := store.admission_edges(after_event_id=cursor, limit=2):
            pages.extend(page)
            cursor = page[-1]["event_id"]
        assert [row["event_id"] for row in pages] == sorted(
            row["event_id"] for row in pages
        )
        assert len({row["ticket_id"] for row in pages}) == len(admissions)
        assert next(row for row in pages if row["ticket_id"] == child.id)[
            "proposer_ticket_id"
        ] == parent.id
        assert next(row for row in pages if row["ticket_id"] == preadmitted.id)[
            "proposer_ticket_id"
        ] is None
        with pytest.raises(ValueError, match="cursor or page limit"):
            store.admission_edges(limit=257)

    asyncio.run(scenario())


def test_registered_help_admits_only_inherited_read_scope_and_needs_worker(
    store: PostgresStore, tmp_path: Path,
) -> None:
    class ReadbackWorker:
        async def execute(self, lease):
            return WorkerResult(lease.ticket.id, WorkerVerdict.BLOCKED,
                                detail="synthetic specialist dispatch only")

    worker = ReadbackWorker()
    registration = SpecialistRegistration("readback_v1", worker, request_budget=2)
    specialist_store = PostgresStore(
        store.dsn, store.engagement_id, store.schema,
        specialists={registration.key: registration},
    )
    source = StoredTicket.from_mission(ticket(store, locks=("account:bob",)))
    assert store.admit_ticket(source)

    async def scenario() -> None:
        lease = await specialist_store.try_lease(source.id, "mapper", 10)
        assert lease is not None
        evidence = artifact(store, tmp_path, "review source", producer_lease=lease)
        result = WorkerResult(
            source.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(
                source.id, registration.key, "Review the captured authorization boundary", (evidence,),
            ),),
        )
        await specialist_store.record_result(lease, result)
        await specialist_store.record_result(lease, result)

        admissions = [event for event in store.events()
                      if event["event_type"] == "TICKET_ADMITTED"
                      and event["payload"].get("specialist_key") == registration.key]
        assert len(admissions) == 1
        child_id = admissions[0]["ticket_id"]
        assert admissions[0]["payload"]["proposer_ticket_id"] == source.id
        assert admissions[0]["payload"]["source_evidence_ids"] == [evidence]
        assert store.ticket_status(source.id) is TicketStatus.BLOCKED
        assert store.ticket_status(child_id) is TicketStatus.READY
        ready = {item.id: item for item in await specialist_store.list_ready()}
        child = ready[child_id]
        assert child.specialist_key == registration.key
        assert child.mission.persona == source.mission.persona
        assert child.mission.target_url == source.mission.target_url
        assert child.mission.request_allowlist == (("GET", source.mission.target_url),)
        assert child.mission.permitted_tools == ("http",)
        assert child.mission.permitted_actions == ("read",)
        assert child.mission.resource_locks == source.mission.resource_locks
        assert child.mission.request_budget == 2
        assert not child.mission.persistent_action
        assert child.max_cost_usd == 0
        assert "Review the captured" not in child.mission.hypothesis
        assert "Review the captured authorization boundary" not in json.dumps(
            [event["payload"] for event in store.events()]
        )
        assert await store.try_lease(child_id, "generic-worker", 10) is None
        registered_lease = await specialist_store.try_lease(child_id, "specialist-worker", 10)
        assert registered_lease is not None
        assert registered_lease.ticket.specialist_key == registration.key
        await specialist_store.record_result(
            registered_lease, await worker.execute(registered_lease),
        )

    asyncio.run(scenario())


def test_help_rejects_forged_source_and_does_not_expand_unsafe_or_exhausted_scope(
    store: PostgresStore, tmp_path: Path,
) -> None:
    class ReadbackWorker:
        async def execute(self, lease):
            raise AssertionError("admission checks must not dispatch the worker")

    registration = SpecialistRegistration("readback_v1", ReadbackWorker(), request_budget=2)
    specialist_store = PostgresStore(
        store.dsn, store.engagement_id, store.schema,
        specialists={registration.key: registration},
    )

    async def scenario() -> None:
        source = StoredTicket.from_mission(ticket(store))
        unrelated = StoredTicket.from_mission(ticket(store, path="/api/projects/other"))
        store.admit_ticket(source)
        store.admit_ticket(unrelated)
        lease = await specialist_store.try_lease(source.id, "mapper", 10)
        unrelated_lease = await specialist_store.try_lease(unrelated.id, "other", 10)
        assert lease is not None and unrelated_lease is not None
        foreign = artifact(store, tmp_path, "other lease help source", producer_lease=unrelated_lease)
        with pytest.raises(ValueError, match="not produced under this lease"):
            await specialist_store.record_result(lease, WorkerResult(
                source.id, WorkerVerdict.HELP_REQUESTED,
                help_requests=(HelpRequest(source.id, registration.key, "review", (foreign,)),),
            ))
        assert store.ticket_status(source.id) is TicketStatus.LEASED
        assert not [event for event in store.events() if event["payload"].get("specialist_key")]
        await specialist_store.record_result(unrelated_lease, WorkerResult(
            unrelated.id, WorkerVerdict.BLOCKED, detail="independent stop",
        ))
        source_artifact = artifact(store, tmp_path, "source capture", producer_lease=lease)
        # Four existing reservations leave only one request: the registered
        # specialist's two-request budget cannot be admitted.
        assert store.reserve_controller_requests(4, "prior-traffic", "controlled fixture")
        await specialist_store.record_result(lease, WorkerResult(
            source.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(source.id, registration.key, "review", (source_artifact,)),),
        ))
        declines = [event for event in store.events() if event["event_type"] == "HELP_REQUEST_DECLINED"]
        assert declines[-1]["payload"]["reason"] == "insufficient remaining engagement request budget"

    asyncio.run(scenario())


def test_help_post_only_source_cannot_auto_admit_readback(
    store: PostgresStore, tmp_path: Path,
) -> None:
    class ReadbackWorker:
        async def execute(self, lease):
            raise AssertionError("POST-only source must never dispatch a specialist")

    registration = SpecialistRegistration("readback_v1", ReadbackWorker(), request_budget=2)
    specialist_store = PostgresStore(
        store.dsn, store.engagement_id, store.schema,
        specialists={registration.key: registration},
    )
    base = ticket(store)
    post_only = StoredTicket.from_mission(replace(
        base, request_allowlist=(("POST", base.target_url),),
        permitted_actions=("write",), persistent_action=True,
        resource_locks=("account:bob",),
    ))
    competitor = StoredTicket.from_mission(ticket(
        store, path="/api/projects/competitor", locks=("account:bob",),
    ))
    store.admit_ticket(post_only)
    store.admit_ticket(competitor)

    async def scenario() -> None:
        lease = await specialist_store.try_lease(post_only.id, "mapper", 10)
        assert lease is not None
        evidence = artifact(store, tmp_path, "post only capture", producer_lease=lease)
        await specialist_store.record_result(lease, WorkerResult(
            post_only.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(post_only.id, registration.key, "review", (evidence,)),),
        ))
        declines = [event for event in store.events() if event["event_type"] == "HELP_REQUEST_DECLINED"]
        assert declines[-1]["payload"]["reason"] == "persistent source requires reconciliation"
        assert store.ticket_status(post_only.id) is TicketStatus.INCOMPLETE
        with store._connection() as conn:
            held = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE ticket_id=%s", (post_only.id,),
            ).fetchone()
        assert held is not None and held["quarantined"]
        assert await store.try_lease(competitor.id, "other-worker", 10) is None
        assert not [event for event in store.events()
                    if event["event_type"] == "TICKET_ADMITTED"
                    and event["payload"].get("specialist_key")]

    asyncio.run(scenario())


def test_persistent_help_with_safe_read_route_still_quarantines_and_blocked_does_too(
    store: PostgresStore, tmp_path: Path,
) -> None:
    class ReadbackWorker:
        async def execute(self, lease):
            raise AssertionError("ambiguous persistent source must not dispatch help")

    registration = SpecialistRegistration("readback_v1", ReadbackWorker(), request_budget=2)
    specialist_store = PostgresStore(
        store.dsn, store.engagement_id, store.schema,
        specialists={registration.key: registration},
    )
    base = ticket(store, path="/api/projects/safe-read-parent")
    persistent = StoredTicket.from_mission(replace(
        base, request_allowlist=(("GET", base.target_url), ("POST", base.target_url)),
        permitted_actions=("read", "write"), persistent_action=True,
        resource_locks=("object:first",),
    ))
    blocked_base = ticket(store, path="/api/projects/blocked-parent")
    blocked = StoredTicket.from_mission(replace(
        blocked_base,
        request_allowlist=(("GET", blocked_base.target_url), ("POST", blocked_base.target_url)),
        permitted_actions=("read", "write"), persistent_action=True,
        resource_locks=("object:second",),
    ))
    first_rival = StoredTicket.from_mission(ticket(
        store, path="/api/projects/first-rival", locks=("object:first",),
    ))
    second_rival = StoredTicket.from_mission(ticket(
        store, path="/api/projects/second-rival", locks=("object:second",),
    ))
    for item in (persistent, blocked, first_rival, second_rival):
        store.admit_ticket(item)

    async def scenario() -> None:
        first_lease = await specialist_store.try_lease(persistent.id, "worker-1", 10)
        second_lease = await specialist_store.try_lease(blocked.id, "worker-2", 10)
        assert first_lease is not None and second_lease is not None
        source = artifact(store, tmp_path, "ambiguous action capture", producer_lease=first_lease)
        await specialist_store.record_result(first_lease, WorkerResult(
            persistent.id, WorkerVerdict.HELP_REQUESTED,
            help_requests=(HelpRequest(persistent.id, registration.key, "review", (source,)),),
        ))
        await specialist_store.record_result(second_lease, WorkerResult(
            blocked.id, WorkerVerdict.BLOCKED,
            detail="worker stopped after a possible mutation",
        ))
        assert store.ticket_status(persistent.id) is TicketStatus.INCOMPLETE
        assert store.ticket_status(blocked.id) is TicketStatus.INCOMPLETE
        with store._connection() as conn:
            held = conn.execute(
                "SELECT ticket_id,quarantined FROM resource_leases WHERE ticket_id=ANY(%s)",
                ([persistent.id, blocked.id],),
            ).fetchall()
        assert {row["ticket_id"] for row in held} == {persistent.id, blocked.id}
        assert all(row["quarantined"] for row in held)
        assert await store.try_lease(first_rival.id, "worker-3", 10) is None
        assert await store.try_lease(second_rival.id, "worker-4", 10) is None
        assert not [event for event in store.events()
                    if event["event_type"] == "TICKET_ADMITTED"
                    and event["payload"].get("specialist_key")]

    asyncio.run(scenario())


def test_stop_prevents_new_dispatch_from_an_existing_thread_lease(store: PostgresStore) -> None:
    mission = StoredTicket.from_mission(ticket(store))
    assert store.admit_ticket(mission)
    lease = asyncio.run(store.try_lease(mission.id, "worker", 10))
    assert lease is not None
    assert store.reserve_requests(lease, 1, "before-stop")
    store.stop("operator stop")
    assert store.current_lease_id(mission.id) is None
    assert not asyncio.run(store.heartbeat(lease, 10))
    with pytest.raises(BudgetExceeded, match="stopped"):
        store.reserve_requests(lease, 1, "after-stop")
    assert store.request_usage() == (1, 5)


def test_policy_identity_is_recorded_and_legacy_default_fields_replay(store: PostgresStore) -> None:
    version, digest = store.policy_identity()
    admitted = [event for event in store.events() if event["event_type"] == "ENGAGEMENT_ADMITTED"]
    assert len(admitted) == 1
    assert admitted[0]["payload"] == {"policy_version": version, "policy_sha256": digest}
    assert version == "policy-json-v1" and len(digest) == 64

    with store._connection() as conn:
        record = conn.execute(
            "SELECT policy FROM engagements WHERE engagement_id=%s", (store.engagement_id,),
        ).fetchone()["policy"]
        # Simulate an admission before rate and durable ticket bounds. Semantic defaults still
        # permit idempotent admission after a software upgrade.
        conn.execute(
            "UPDATE engagements SET policy=policy-'max_requests_per_second'-'max_request_burst'"
            "-'max_tickets'-'max_ticket_depth' "
            "WHERE engagement_id=%s", (store.engagement_id,),
        )
    policy = EngagementPolicy(**record)
    assert not store.admit_engagement(policy)
    with pytest.raises(ValueError, match="immutable"):
        store.admit_engagement(replace(policy, max_requests_per_second=2.0, max_request_burst=2))


def test_dependency_waits_for_independent_proof(store: PostgresStore, tmp_path: Path) -> None:
    hunt = StoredTicket.from_mission(ticket(store, locks=("project-a",)))
    chain = StoredTicket.from_mission(ticket(store, path="/api/projects/project-b",
                                             prerequisites=(hunt.id,)))
    store.admit_ticket(hunt)
    store.admit_ticket(chain)
    async def run() -> None:
        assert await store.try_lease(chain.id, "chain-worker", 10) is None
        lease = await store.try_lease(hunt.id, "hunter", 10)
        assert lease is not None
        proof = artifact(store, tmp_path, "hunter foreign canary", producer_lease=lease)
        baseline = artifact(store, tmp_path, "hunter owner baseline", producer_lease=lease)
        control = artifact(store, tmp_path, "hunter wrong-value control", producer_lease=lease)
        assert store.record_observation(Observation(
            engagement_id=store.engagement_id, ticket_id=hunt.id, persona="bob",
            source="http", artifact_sha256=proof, summary="foreign canary returned",
            confidence="observed",
        ))
        candidate = Candidate(
            engagement_id=store.engagement_id, ticket_id=hunt.id,
            protected_effect="Bob reads Alice's private canary", proof_artifacts=(proof,),
            baseline_artifacts=(baseline,), control_artifacts=(control,),
            owner_persona="alice", attacker_persona="bob",
        )
        # A failed candidate insert rolls the ticket transition back too.
        forged = Candidate(
            engagement_id=store.engagement_id, ticket_id=hunt.id,
            protected_effect="unbacked", proof_artifacts=("f" * 64,),
            baseline_artifacts=(baseline,), control_artifacts=(control,),
            owner_persona="alice", attacker_persona="bob",
        )
        with pytest.raises(ValueError):
            await store.record_result(lease, WorkerResult(
                hunt.id, WorkerVerdict.CANDIDATE, evidence_ids=(proof, baseline, control), candidate=forged,
            ))
        assert store.ticket_status(hunt.id) is TicketStatus.LEASED
        with pytest.raises(KeyError):
            store.candidate_status(forged.candidate_id)
        await store.record_result(lease, WorkerResult(
            hunt.id, WorkerVerdict.CANDIDATE, evidence_ids=(proof, baseline, control), candidate=candidate,
        ))
        assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION
        assert await store.try_lease(chain.id, "chain-worker", 10) is None
        return candidate

    candidate = asyncio.run(run())
    assert store.submit_candidate(candidate, "hunter") is CandidateStatus.NEEDS_VERIFICATION
    ready = store.list_candidates_ready_for_verification()
    assert len(ready) == 1
    assert (ready[0].candidate_id, ready[0].hunter_ticket_id,
            ready[0].hunter_worker_id, ready[0].hunter_ticket.id) == (
                candidate.candidate_id, hunt.id, "hunter", hunt.id,
            )
    assert ready[0].assigned_verifier_ticket_id is None
    assert store.list_candidates_ready_for_verification(after_candidate_id=candidate.candidate_id) == ()
    verifier_ticket = StoredTicket.from_mission(ticket(store, path="/api/projects/project-a",
                                                persona="bob", prerequisites=(hunt.id,)))
    assert store.admit_verifier_ticket(candidate.candidate_id, verifier_ticket, "verifier")
    assigned = store.list_candidates_ready_for_verification()
    assert assigned[0].assigned_verifier_ticket_id == verifier_ticket.id
    assert assigned[0].assigned_verifier_worker_id == "verifier"
    with pytest.raises(ValueError, match="matching admitted verifier lease"):
        store.record_verification(candidate.candidate_id, "hunter", CandidateStatus.VERIFIED,
                                  baseline_artifacts=(), proof_artifacts=(),
                                  control_artifacts=(), detail="forged identity")

    async def verify() -> str:
        assert await store.try_lease(verifier_ticket.id, "hunter", 10) is None
        lease = await store.try_lease(verifier_ticket.id, "verifier", 10)
        assert lease is not None
        baseline = artifact(store, tmp_path, "fresh verifier owner baseline", producer_lease=lease)
        control = artifact(store, tmp_path, "fresh verifier falsifying control", producer_lease=lease)
        proof = artifact(store, tmp_path, "fresh verifier foreign canary", producer_lease=lease)
        with pytest.raises(ValueError, match="lease"):
            store.record_verification(candidate.candidate_id, "verifier", CandidateStatus.VERIFIED,
                                      baseline_artifacts=(baseline,), proof_artifacts=(proof,),
                                      control_artifacts=(control,), detail="no lease")
        return store.record_verification(candidate.candidate_id, "verifier", CandidateStatus.VERIFIED,
                                         baseline_artifacts=(baseline,), proof_artifacts=(proof,),
                                         control_artifacts=(control,), detail="cold controls and effect reproduced",
                                         verifier_lease=lease)

    run_id = asyncio.run(verify())
    assert run_id and store.candidate_status(candidate.candidate_id) is CandidateStatus.VERIFIED
    assert store.list_candidates_ready_for_verification() == ()
    assert store.ticket_status(verifier_ticket.id) is TicketStatus.OBSERVED

    async def lease_chain() -> None:
        lease = await store.try_lease(chain.id, "chain-worker", 10)
        assert lease is not None
        await store.record_result(lease, WorkerResult(chain.id, WorkerVerdict.BLOCKED, detail="bounded end"))

    asyncio.run(lease_chain())


def test_expired_persistent_action_stays_incomplete_and_safe_retry_is_fenced(store: PostgresStore) -> None:
    unsafe = StoredTicket.from_mission(ticket(store, path="/api/drafts", persistent=True,
                                              locks=("account:alice",)),
                                       replay_safe=False, max_attempts=2)
    rival = StoredTicket.from_mission(ticket(store, path="/api/drafts/draft-2",
                                             locks=("account:alice",)))
    safe = StoredTicket.from_mission(ticket(store, path="/api/drafts/draft-1"),
                                     replay_safe=True, max_attempts=2)
    store.admit_ticket(unsafe)
    store.admit_ticket(rival)
    store.admit_ticket(safe)

    async def run() -> None:
        old_unsafe = await store.try_lease(unsafe.id, "worker-1", 0.1)
        old_safe = await store.try_lease(safe.id, "worker-2", 0.1)
        assert old_unsafe is not None and old_safe is not None
        time.sleep(0.18)
        ready = await store.list_ready()
        assert safe.id in {item.id for item in ready}
        assert unsafe.id not in {item.id for item in ready}
        assert store.ticket_status(unsafe.id) is TicketStatus.INCOMPLETE
        assert await store.try_lease(rival.id, "worker-4", 10) is None
        with store._connection() as conn:
            held = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE ticket_id=%s", (unsafe.id,)
            ).fetchone()
            assert held is not None and held["quarantined"]
        await store.record_failure(old_unsafe, FailureDisposition.RETRY, "late timeout")
        assert store.ticket_status(unsafe.id) is TicketStatus.INCOMPLETE
        replacement = await store.try_lease(safe.id, "worker-3", 10)
        assert replacement is not None and replacement.attempt == 2
        with pytest.raises(StaleLeaseError):
            await store.record_result(old_safe, WorkerResult(safe.id, WorkerVerdict.BLOCKED))
        await store.record_result(replacement, WorkerResult(safe.id, WorkerVerdict.BLOCKED))

    asyncio.run(run())


def test_heartbeat_loss_marks_same_attempt_incomplete_without_clobbering_successor(store: PostgresStore) -> None:
    lost = StoredTicket.from_mission(ticket(store), replay_safe=True, max_attempts=3)
    successor = StoredTicket.from_mission(ticket(store, path="/api/projects/project-b"),
                                          replay_safe=True, max_attempts=3)
    store.admit_ticket(lost)
    store.admit_ticket(successor)

    async def run() -> None:
        first = await store.try_lease(lost.id, "worker-1", 0.1)
        assert first is not None
        time.sleep(0.18)
        await store.record_failure(first, FailureDisposition.INCOMPLETE, "heartbeat lost")
        assert store.ticket_status(lost.id) is TicketStatus.INCOMPLETE

        old = await store.try_lease(successor.id, "worker-2", 0.1)
        assert old is not None
        time.sleep(0.18)
        await store.list_ready()  # Reaper resets this replay-safe ticket.
        current = await store.try_lease(successor.id, "worker-3", 10)
        assert current is not None and current.attempt == 2
        await store.record_failure(old, FailureDisposition.INCOMPLETE, "late heartbeat loss")
        assert store.ticket_status(successor.id) is TicketStatus.LEASED
        await store.record_result(current, WorkerResult(successor.id, WorkerVerdict.BLOCKED))

    asyncio.run(run())


def test_model_spend_is_atomic_across_coordinators_and_settles_idempotently(store: PostgresStore) -> None:
    peer = PostgresStore(store.dsn, store.engagement_id, store.schema)
    gate = Barrier(2)

    def reserve(instance: PostgresStore, key: str) -> str:
        gate.wait()
        try:
            assert instance.reserve_model_spend(Decimal("0.60"), key, "planner")
            return key
        except BudgetExceeded:
            return "blocked"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda item: reserve(*item), ((store, "model-a"), (peer, "model-b"))))
    winners = [value for value in outcomes if value != "blocked"]
    assert len(winners) == 1
    assert store.model_spend_usage() == (Decimal("0"), Decimal("0.60"), Decimal("1"))
    assert not peer.reserve_model_spend(Decimal("0.60"), winners[0], "planner")
    with pytest.raises(ValueError):
        peer.reserve_model_spend(Decimal("0.50"), winners[0], "planner")
    with pytest.raises(PolicyBlocked):
        peer.reserve_model_spend(Decimal("0.41"), "over-cap", "planner")

    assert store.settle_model_spend(winners[0], Decimal("0.25"))
    assert not store.settle_model_spend(winners[0], Decimal("0.25"))
    assert store.model_spend_usage() == (Decimal("0.25"), Decimal("0"), Decimal("1"))
    assert peer.reserve_model_spend(Decimal("0.70"), "model-after-settle", "verifier")
    with pytest.raises(BudgetExceeded):
        peer.settle_model_spend("model-after-settle", Decimal("0.71"))
    assert peer.settle_model_spend("model-after-settle", Decimal("0"))
    assert store.model_spend_usage() == (Decimal("0.25"), Decimal("0"), Decimal("1"))


def test_observed_mapping_unlocks_dependent_test_without_claiming_clean(store: PostgresStore, tmp_path: Path) -> None:
    mapping = StoredTicket.from_mission(ticket(store, path="/api/projects", persona="alice"))
    dependent = StoredTicket.from_mission(ticket(store, prerequisites=(mapping.id,)))
    store.admit_ticket(mapping)
    store.admit_ticket(dependent)
    async def run() -> None:
        assert await store.try_lease(dependent.id, "hunter", 10) is None
        lease = await store.try_lease(mapping.id, "mapper", 10)
        assert lease is not None
        digest = artifact(store, tmp_path, "authenticated workflow mapping", producer_lease=lease)
        await store.record_result(lease, WorkerResult(mapping.id, WorkerVerdict.OBSERVED,
                                                      evidence_ids=(digest,), detail="Alice project list captured"))
        assert store.ticket_status(mapping.id) is TicketStatus.OBSERVED
        next_lease = await store.try_lease(dependent.id, "hunter", 10)
        assert next_lease is not None
        await store.record_result(next_lease, WorkerResult(dependent.id, WorkerVerdict.BLOCKED))

    asyncio.run(run())


def test_planned_handoff_requires_accepted_prerequisite_and_current_lease(
    store: PostgresStore, tmp_path: Path,
) -> None:
    mapping = StoredTicket.from_mission(ticket(store, path="/api/projects", persona="alice"))
    planner = StoredTicket.from_mission(ticket(
        store, path="/api/planning", persona="bob", prerequisites=(mapping.id,),
    ))
    child = StoredTicket.from_mission(ticket(
        store, path="/api/projects/project-b", prerequisites=(planner.id,),
    ))
    for item in (mapping, planner, child):
        assert store.admit_ticket(item)

    async def run() -> None:
        source_lease = await store.try_lease(mapping.id, "mapper", 30)
        assert source_lease is not None
        accepted = artifact(store, tmp_path, "accepted mapping source", producer_lease=source_lease)
        unaccepted = artifact(store, tmp_path, "unaccepted extra capture", producer_lease=source_lease)
        await store.record_result(source_lease, WorkerResult(
            mapping.id, WorkerVerdict.OBSERVED, evidence_ids=(accepted,),
        ))
        store.record_observation(Observation(
            store.engagement_id, mapping.id, "alice", "http", accepted,
            "Bearer SECRET-MUST-NOT-APPEAR", "observed",
        ))
        planning = store.planning_snapshot((mapping.id, planner.id), limit=1)
        assert planning.tickets[0].result_evidence_ids == (accepted,)
        assert planning.observations[0].lease_bound
        assert "SECRET-MUST-NOT-APPEAR" not in repr(planning)
        assert planning.events_truncated
        with pytest.raises(KeyError):
            store.planning_snapshot((mapping.id, "foreign-ticket"))

        planner_lease = await store.try_lease(planner.id, "planner", 30)
        assert planner_lease is not None
        store.require_prerequisite_artifacts(planner_lease, (accepted,))
        with pytest.raises(ValueError, match="accepted prerequisite"):
            store.require_prerequisite_artifacts(planner_lease, (unaccepted,))
        own_summary = artifact(store, tmp_path, "synthetic planning summary", producer_lease=planner_lease)
        store.require_lease_artifacts(planner_lease, (own_summary,))
        with pytest.raises(ValueError, match="not produced under this lease"):
            store.require_lease_artifacts(planner_lease, (accepted,))
        await store.record_result(planner_lease, WorkerResult(
            planner.id, WorkerVerdict.PLANNED, evidence_ids=(own_summary,),
        ))
        assert store.ticket_status(planner.id) is TicketStatus.PLANNED
        with pytest.raises(StaleLeaseError):
            store.require_lease_artifacts(planner_lease, (own_summary,))
        child_lease = await store.try_lease(child.id, "hunter", 30)
        assert child_lease is not None
        await store.record_result(child_lease, WorkerResult(child.id, WorkerVerdict.BLOCKED))

    asyncio.run(run())


def test_artifact_metadata_without_matching_local_bytes_is_rejected(store: PostgresStore, tmp_path: Path) -> None:
    missing = tmp_path / ("0" * 64)
    with pytest.raises(ValueError, match="not accessible"):
        store.record_artifact("0" * 64, 10, "application/json", str(missing), True)
    missing.write_bytes(b"not-the-declared-hash")
    with pytest.raises(ValueError, match="disagreed"):
        store.record_artifact("0" * 64, len(b"not-the-declared-hash"),
                              "application/json", str(missing), True)
    with pytest.raises(ValueError, match="declared size"):
        store.record_artifact(hashlib.sha256(missing.read_bytes()).hexdigest(), 1,
                              "application/json", str(missing), True)


def test_stale_verifier_lease_cannot_promote_candidate(store: PostgresStore, tmp_path: Path) -> None:
    hunt = StoredTicket.from_mission(ticket(store))
    store.admit_ticket(hunt)

    async def create_candidate() -> Candidate:
        lease = await store.try_lease(hunt.id, "hunter", 10)
        assert lease is not None
        baseline = artifact(store, tmp_path, "stale hunter baseline", producer_lease=lease)
        control = artifact(store, tmp_path, "stale hunter control", producer_lease=lease)
        proof = artifact(store, tmp_path, "stale hunter proof", producer_lease=lease)
        candidate = Candidate(store.engagement_id, hunt.id, "controlled foreign canary",
                              (proof,), (control,), (baseline,), "alice", "bob")
        await store.record_result(lease, WorkerResult(hunt.id, WorkerVerdict.CANDIDATE,
                                                      (baseline, control, proof), candidate=candidate))
        return candidate

    candidate = asyncio.run(create_candidate())
    verifier = StoredTicket.from_mission(ticket(store, prerequisites=(hunt.id,)), max_attempts=2)
    store.admit_verifier_ticket(candidate.candidate_id, verifier, "verifier-one")

    async def expire() -> None:
        old = await store.try_lease(verifier.id, "verifier-one", 0.1)
        assert old is not None
        # A fresh verifier's bytes cannot be claimed by an expired lease.
        old_baseline = artifact(store, tmp_path, "old verifier baseline", producer_lease=old)
        old_control = artifact(store, tmp_path, "old verifier control", producer_lease=old)
        old_proof = artifact(store, tmp_path, "old verifier proof", producer_lease=old)
        time.sleep(0.18)
        with pytest.raises(StaleLeaseError):
            store.record_verification(candidate.candidate_id, "verifier-one", CandidateStatus.VERIFIED,
                                      baseline_artifacts=(old_baseline,), control_artifacts=(old_control,),
                                      proof_artifacts=(old_proof,), detail="expired",
                                      verifier_lease=old)
        assert await store.try_lease(verifier.id, "verifier-two", 10) is None
        replacement = await store.try_lease(verifier.id, "verifier-one", 10)
        assert replacement is not None and replacement.attempt == 2
        with pytest.raises(ValueError, match="not produced under this lease"):
            store.record_verification(candidate.candidate_id, "verifier-one", CandidateStatus.VERIFIED,
                                      baseline_artifacts=(old_baseline,), control_artifacts=(old_control,),
                                      proof_artifacts=(old_proof,), detail="borrowed old evidence",
                                      verifier_lease=replacement)
        assert store.candidate_status(candidate.candidate_id) is CandidateStatus.NEEDS_VERIFICATION
        fresh_baseline = artifact(store, tmp_path, "new verifier baseline", producer_lease=replacement)
        fresh_control = artifact(store, tmp_path, "new verifier control", producer_lease=replacement)
        fresh_proof = artifact(store, tmp_path, "new verifier proof", producer_lease=replacement)
        store.record_verification(candidate.candidate_id, "verifier-one", CandidateStatus.VERIFIED,
                                  baseline_artifacts=(fresh_baseline,), control_artifacts=(fresh_control,),
                                  proof_artifacts=(fresh_proof,), detail="fresh controlled proof",
                                  verifier_lease=replacement)

    asyncio.run(expire())


def test_ticket_model_spend_needs_live_lease_and_respects_ticket_cap(store: PostgresStore) -> None:
    bounded = StoredTicket.from_mission(ticket(store), max_cost_usd=Decimal("0.30"))
    store.admit_ticket(bounded)
    with pytest.raises(ValueError, match="live lease"):
        store.reserve_model_spend(Decimal("0.10"), "unleased", "planner", bounded.id)

    async def run() -> None:
        lease = await store.try_lease(bounded.id, "worker", 10)
        assert lease is not None
        assert store.reserve_model_spend(Decimal("0.20"), "ticket-model-1", "planner", bounded.id, lease=lease)
        with pytest.raises(BudgetExceeded, match="ticket"):
            store.reserve_model_spend(Decimal("0.11"), "ticket-model-over", "planner", bounded.id, lease=lease)
        assert store.settle_model_spend("ticket-model-1", Decimal("0.15"))
        assert store.reserve_model_spend(Decimal("0.15"), "ticket-model-2", "planner", bounded.id, lease=lease)
        await store.record_result(lease, WorkerResult(bounded.id, WorkerVerdict.BLOCKED))
        with pytest.raises(StaleLeaseError):
            store.reserve_model_spend(Decimal("0.01"), "late-model", "planner", bounded.id, lease=lease)

    asyncio.run(run())


def test_authenticated_artifact_reader_validates_plaintext_digest(store: PostgresStore, tmp_path: Path) -> None:
    raw = b'{"controlled":"encrypted artifact"}'
    digest = hashlib.sha256(raw).hexdigest()
    encrypted_path = tmp_path / digest
    encrypted_path.write_bytes(b"ciphertext-representation")
    encrypted = PostgresStore(store.dsn, store.engagement_id, store.schema,
                              artifact_reader=lambda requested: raw if requested == digest else b"")
    assert encrypted.record_artifact(digest, len(raw), "application/json", str(encrypted_path), True)
    forged_reader = PostgresStore(store.dsn, store.engagement_id, store.schema,
                                  artifact_reader=lambda _requested: b"wrong-plaintext")
    with pytest.raises(ValueError, match="reader bytes"):
        forged_reader.record_artifact(digest, len(raw), "application/json", str(encrypted_path), True)


def test_post_result_evidence_admission_requires_accepted_lease_source(
    store: PostgresStore, tmp_path: Path,
) -> None:
    parent = StoredTicket.from_mission(ticket(store, path="/api/observed"))
    child = StoredTicket.from_mission(ticket(
        store, path="/api/derived", prerequisites=(parent.id,),
    ))
    other = StoredTicket.from_mission(ticket(store, path="/api/unrelated"))
    store.admit_ticket(parent)
    store.admit_ticket(other)
    with pytest.raises(ValueError, match="observed completed"):
        store.admit_evidence_derived_ticket(child, {parent.id: ("a" * 64,)})

    async def finish() -> tuple[str, str]:
        lease = await store.try_lease(parent.id, "observer", 10)
        unrelated = await store.try_lease(other.id, "unrelated", 10)
        assert lease is not None and unrelated is not None
        accepted = artifact(store, tmp_path, "accepted source", producer_lease=lease)
        wrong = artifact(store, tmp_path, "different lease", producer_lease=unrelated)
        await store.record_result(lease, WorkerResult(
            parent.id, WorkerVerdict.OBSERVED, evidence_ids=(accepted,),
        ))
        await store.record_result(unrelated, WorkerResult(
            other.id, WorkerVerdict.OBSERVED, evidence_ids=(wrong,),
        ))
        return accepted, wrong

    accepted, wrong = asyncio.run(finish())
    with pytest.raises(ValueError, match="absent from accepted result"):
        store.admit_evidence_derived_ticket(child, {parent.id: (wrong,)})
    with pytest.raises(ValueError, match="prerequisite"):
        store.admit_evidence_derived_ticket(
            StoredTicket.from_mission(ticket(store, path="/api/no-source-link")),
            {parent.id: (accepted,)},
        )
    assert store.admit_evidence_derived_ticket(child, {parent.id: (accepted,)})
    assert not store.admit_evidence_derived_ticket(child, {parent.id: (accepted,)})
    assert store.ticket_status(child.id) is TicketStatus.READY
    events = [event for event in store.events()
              if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
    assert len(events) == 1
    assert events[0]["payload"]["source_evidence"] == {parent.id: [accepted]}

    selected_child = StoredTicket.from_mission(ticket(
        store, path="/api/controller-selected", prerequisites=(parent.id,),
    ))
    opportunity = EvidenceOpportunity(
        opportunity_id=accepted, kind=OpportunityKind.CROSS_PERSONA_READ,
        target_url=selected_child.mission.target_url,
        persona=selected_child.mission.persona,
        evidence_tier=EvidenceTier.OBSERVED,
        source_artifact_ids=(accepted,), potential_impact=5,
        reachability=4, information_gain=4,
        estimated_requests=1, operational_risk=1,
        prerequisite_ids=(parent.id,),
    )
    decision = WorkDecision(opportunity, DecisionState.SELECTED,
                            "observed, in scope and within controller bounds")
    with pytest.raises(ValueError, match="selected decision disagrees"):
        store.admit_evidence_derived_ticket(
            selected_child, {parent.id: (accepted,)},
            decision=WorkDecision(opportunity, DecisionState.INFERRED_ONLY, "not observed"),
        )
    assert store.admit_evidence_derived_ticket(
        selected_child, {parent.id: (accepted,)}, decision=decision,
    )
    with pytest.raises(ValueError, match="changed its basis"):
        store.admit_evidence_derived_ticket(selected_child, {parent.id: (accepted,)})
    selected_event = next(event for event in store.events()
                          if event["ticket_id"] == selected_child.id
                          and event["event_type"] == "TICKET_EVIDENCE_DERIVED")
    assert selected_event["payload"]["controller_decision"]["kind"] == "CROSS_PERSONA_READ"
    assert selected_event["payload"]["controller_decision"]["source_artifact_ids"] == [accepted]
