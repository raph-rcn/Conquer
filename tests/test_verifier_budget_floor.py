"""Durable proof allowance cannot be spent by unrelated local RPC work."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import pytest

from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.decision_engine import (
    DecisionState, EvidenceOpportunity, EvidenceTier, OpportunityKind, WorkDecision,
)
from swarm_harness.storage import BudgetExceeded, PostgresStore, StoredTicket, migrate
from swarm_harness.reactive_reads import ReactiveObservedReadPlanner


BASE = "http://127.0.0.1:41234"


def test_restarted_planner_refuses_a_changed_proof_floor() -> None:
    class AdmissionOnlyStore:
        engagement_id = "proof-floor-drift"

        @staticmethod
        def observed_read_admissions(**_kwargs):
            return ({"ticket": object(), "source_evidence": {},
                     "observed_read_verifier_floor": 10},)

    policy = EngagementPolicy(
        engagement_id="proof-floor-drift", allowed_origins=(BASE,),
        allowed_personas=("owner", "peer"), allowed_actions=("read",),
    )
    plan = AuthPlan(
        BASE + "/login", BASE + "/identity",
        {"owner": "tenant-owner", "peer": "tenant-peer"},
        lambda _persona: "synthetic-password",
    )
    with pytest.raises(ValueError, match="proof floor differs"):
        ReactiveObservedReadPlanner(
            AdmissionOnlyStore(), policy, plan, lambda _digest: b"",
            owner_persona="owner", owner_tenant="tenant-owner",
            attacker_persona="peer", attacker_tenant="tenant-peer",
            mode_for=lambda _ticket_id: "authenticated_discovery",
            register_read=lambda _ticket_id, _descriptor: None,
        )


def _ticket(
    store: PostgresStore, path: str, budget: int, *,
    prerequisites: tuple[str, ...] = (),
) -> StoredTicket:
    identifier = str(uuid4())
    url = BASE + path
    return StoredTicket.from_mission(MissionTicket(
        engagement_id=store.engagement_id, target_url=url, persona="peer",
        hypothesis="Synthetic exact read reservation", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="captured response", stop_criterion="budget or policy denial",
        request_budget=budget, request_allowlist=(("GET", url),),
        prerequisites=prerequisites,
        ticket_id=identifier, idempotency_key=identifier,
    ))


def test_observed_read_floor_survives_candidate_assignment_and_counts_spent_proof() -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL proof-budget test")
    schema = "proof_floor_" + uuid4().hex
    migrate(dsn, schema)
    store = PostgresStore(dsn, str(uuid4()), schema)
    policy = EngagementPolicy(
        engagement_id=store.engagement_id, allowed_origins=(BASE,),
        allowed_personas=("owner", "peer"), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=49,
        max_concurrency=4,
    )
    try:
        assert store.admit_engagement(policy)
        discovery = _ticket(store, "/discovery", 40)
        read_one = _ticket(store, "/owner-1/export", 12)
        read_two = _ticket(store, "/owner-2/export", 12)
        verifier_one = _ticket(store, "/verify-1", 10)
        verifier_two = _ticket(store, "/verify-2", 10)
        for ticket in (discovery, read_one, read_two, verifier_one, verifier_two):
            assert store.admit_ticket(ticket)
        # These are synthetic *durable state* rows, not a bypass of normal
        # evidence-derived admission in an engagement. The test isolates the
        # reservation transaction after that admission has committed.
        with store._connection() as conn:
            for read in (read_one, read_two):
                store._event(conn, store.engagement_id, read.id,
                             "TICKET_EVIDENCE_DERIVED", {
                                 "controller_decision": {
                                     "strategy": "bounded_observed_v1",
                                     "kind": "CROSS_PERSONA_READ",
                                 },
                             })

        async def leases():
            return (
                await store.try_lease(discovery.id, "discovery-worker", 60),
                await store.try_lease(verifier_one.id, "verifier-one", 60),
                await store.try_lease(verifier_two.id, "verifier-two", 60),
            )

        discovery_lease, first_lease, second_lease = asyncio.run(leases())
        assert discovery_lease and first_lease and second_lease
        for index in range(5):
            assert store.reserve_requests(
                discovery_lease, 1, f"discovery-{index}",
                observed_read_verifier_floor=10,
            )
        assert store.request_usage() == (5, 49)
        with pytest.raises(BudgetExceeded, match="proof request allowance"):
            store.reserve_requests(discovery_lease, 1, "discovery-sixth",
                                   observed_read_verifier_floor=10)
        assert store.request_usage() == (5, 49)

        with store._connection() as conn:
            for read, verifier in ((read_one, verifier_one), (read_two, verifier_two)):
                candidate_id = str(uuid4())
                conn.execute(
                    "UPDATE tickets SET status='CANDIDATE' WHERE ticket_id=%s",
                    (read.id,),
                )
                conn.execute(
                    """INSERT INTO candidates(candidate_id,engagement_id,ticket_id,
                       protected_effect,baseline_artifacts,proof_artifacts,
                       control_artifacts,owner_persona,attacker_persona,hunter_worker_id,status)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'NEEDS_VERIFICATION')""",
                    (candidate_id, store.engagement_id, read.id, "synthetic private value",
                     Jsonb([]), Jsonb([]), Jsonb([]), "owner", "peer", "hunter"),
                )
                conn.execute(
                    """INSERT INTO verification_assignments
                       (candidate_id,verifier_ticket_id,verifier_worker_id)
                       VALUES (%s,%s,%s)""",
                    (candidate_id, verifier.id, "verifier"),
                )

        for index in range(10):
            assert store.reserve_requests(first_lease, 1, f"first-{index}",
                                          observed_read_verifier_floor=10)
        assert store.request_usage() == (15, 49)
        # Once the first verifier has spent its own share, unrelated work can
        # use the released margin but must leave the second verifier ten.
        for index in range(24):
            assert store.reserve_requests(
                discovery_lease, 1, f"later-discovery-{index}",
                observed_read_verifier_floor=10,
            )
        assert store.request_usage() == (39, 49)
        with pytest.raises(BudgetExceeded, match="proof request allowance"):
            store.reserve_requests(discovery_lease, 1, "discovery-after-first",
                                   observed_read_verifier_floor=10)
        # The first verifier's ten consumed requests no longer hold ten
        # *additional* requests while its candidate is still pending.
        for index in range(10):
            assert store.reserve_requests(second_lease, 1, f"second-{index}",
                                          observed_read_verifier_floor=10)
        assert store.request_usage() == (49, 49)
        assert not store.reserve_requests(first_lease, 1, "first-0",
                                          observed_read_verifier_floor=10)
        with store._connection() as conn:
            conn.execute(
                "UPDATE candidates SET status='VERIFIED' WHERE engagement_id=%s",
                (store.engagement_id,),
            )
            assert store._pending_observed_read_proof_floor(
                conn, discovery.id, 10,
            ) == 0
        with pytest.raises(ValueError):
            store.reserve_requests(discovery_lease, 1, "invalid-floor",
                                   observed_read_verifier_floor=True)
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_guarded_read_admission_rechecks_raced_reservations_atomically(
    tmp_path: Path,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL proof-budget test")
    schema = "proof_admit_" + uuid4().hex
    migrate(dsn, schema)
    store = PostgresStore(dsn, str(uuid4()), schema)
    policy = EngagementPolicy(
        engagement_id=store.engagement_id, allowed_origins=(BASE,),
        allowed_personas=("owner", "peer"), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=24,
        max_concurrency=2,
    )
    try:
        assert store.admit_engagement(policy)
        source = _ticket(store, "/source", 1)
        discovery = _ticket(store, "/unrelated", 8)
        assert store.admit_ticket(source) and store.admit_ticket(discovery)

        async def source_leases():
            return (
                await store.try_lease(source.id, "source-worker", 60),
                await store.try_lease(discovery.id, "unrelated-worker", 60),
            )

        source_lease, discovery_lease = asyncio.run(source_leases())
        assert source_lease and discovery_lease
        raw = b'{"observed":"local synthetic source"}'
        digest = hashlib.sha256(raw).hexdigest()
        path = tmp_path / digest
        path.write_bytes(raw)
        assert store.record_artifact(
            digest, len(raw), "application/json", str(path), False,
            producer_lease=source_lease,
        )
        asyncio.run(store.record_result(source_lease, WorkerResult(
            source.id, WorkerVerdict.OBSERVED, evidence_ids=(digest,),
        )))
        # This reservation represents another controller winning after the
        # planner computed its available-capacity snapshot.
        assert store.reserve_requests(discovery_lease, 3, "raced-discovery")

        def decision(ticket: StoredTicket) -> WorkDecision:
            opportunity = EvidenceOpportunity(
                opportunity_id=ticket.id, kind=OpportunityKind.CROSS_PERSONA_READ,
                target_url=ticket.mission.target_url, persona="peer",
                evidence_tier=EvidenceTier.OBSERVED,
                source_artifact_ids=(digest,), potential_impact=5,
                reachability=4, information_gain=4,
                estimated_requests=ticket.mission.request_budget,
                operational_risk=1, prerequisite_ids=(source.id,),
            )
            return WorkDecision(opportunity, DecisionState.SELECTED,
                                "observed source and owner-only test contract")

        oversized = _ticket(store, "/owner-oversized/export", 12,
                            prerequisites=(source.id,))
        with pytest.raises(BudgetExceeded, match="read and independent proof"):
            store.admit_evidence_derived_ticket(
                oversized, {source.id: (digest,)}, decision=decision(oversized),
                observed_read_verifier_floor=10,
            )
        assert oversized.id not in store.list_ticket_ids()

        bounded = _ticket(store, "/owner-bounded/export", 10,
                          prerequisites=(source.id,))
        assert store.admit_evidence_derived_ticket(
            bounded, {source.id: (digest,)}, decision=decision(bounded),
            observed_read_verifier_floor=10,
        )
        recovered, = store.observed_read_admissions()
        assert recovered["ticket"] == bounded
        assert recovered["observed_read_verifier_floor"] == 10
        assert store.request_usage() == (3, 24)  # floor is held, not charged
        assert store.reserve_requests(
            discovery_lease, 1, "last-unrelated",
            observed_read_verifier_floor=10,
        )
        with pytest.raises(BudgetExceeded, match="proof request allowance"):
            store.reserve_requests(discovery_lease, 1, "exceeds-held-capacity",
                                   observed_read_verifier_floor=10)
        read_lease = asyncio.run(store.try_lease(bounded.id, "read-worker", 60))
        assert read_lease is not None
        assert store.reserve_requests(read_lease, 1, "read-spends-own-budget",
                                      observed_read_verifier_floor=10)
        # Replaying the same exact admission is idempotent after usage changes;
        # attempting to reinterpret it as an unprotected admission is not.
        assert not store.admit_evidence_derived_ticket(
            bounded, {source.id: (digest,)}, decision=decision(bounded),
            observed_read_verifier_floor=10,
        )
        with pytest.raises(ValueError, match="changed its basis"):
            store.admit_evidence_derived_ticket(
                bounded, {source.id: (digest,)}, decision=decision(bounded),
            )
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
