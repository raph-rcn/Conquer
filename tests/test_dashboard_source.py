"""PostgreSQL dashboard source: live state, bounded metadata, no false coverage."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import json
import os
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import pytest

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from swarm_harness.artifacts import ArtifactStore
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.dashboard import public_payload
from swarm_harness.dashboard_source import PostgresDashboardSource
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


@pytest.fixture
def store():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL dashboard integration test")
    schema = f"dashboard_{uuid4().hex}"
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    instance = PostgresStore(dsn, engagement_id, schema)
    instance.admit_engagement(EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("alice", "bob"),
        allowed_actions=("read", "reason"),
        allowed_ip_networks=("127.0.0.0/8",),
        max_requests=10,
        max_model_cost_usd=1.0,
    ))
    try:
        yield instance
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_snapshot_tracks_real_states_budgets_and_never_promotes_drained_to_complete(store: PostgresStore, tmp_path) -> None:
    secret = "QUERY_SECRET_DO_NOT_DISPLAY"
    target_url = f"http://127.0.0.1:12345/api/projects/project-a?token={secret}"
    mission = MissionTicket(
        engagement_id=store.engagement_id, target_url=target_url, persona="bob",
        hypothesis=f"private_hypothesis_{secret}", permitted_tools=("http_executor",),
        permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
        success_criterion="foreign canary bytes", stop_criterion="control disagreement",
        request_budget=5, request_allowlist=(("GET", target_url),),
    )
    ticket = StoredTicket.from_mission(mission, max_cost_usd=Decimal("1"))
    store.admit_ticket(ticket)
    source = PostgresDashboardSource(store)
    admitted = source.snapshot()
    assert admitted.counts.ready == 1 and admitted.phase == "RECON"
    assert admitted.coverage_status == "UNASSESSED"
    assert admitted.run_status == "READY"

    artifacts = ArtifactStore(tmp_path / f"private-{secret}" / "artifacts")
    raw = (b"hunter proof", b"hunter baseline", b"hunter control")
    proof, baseline, control = tuple(artifacts.put(part) for part in raw)
    candidate = Candidate(
        engagement_id=store.engagement_id, ticket_id=ticket.id,
        protected_effect=f"controlled effect {secret}", baseline_artifacts=(baseline,),
        proof_artifacts=(proof,), control_artifacts=(control,),
        owner_persona="alice", attacker_persona="bob",
    )

    async def hunt() -> None:
        lease = await store.try_lease(ticket.id, f"worker_{secret}", 10)
        assert lease is not None
        for digest, data in zip((proof, baseline, control), raw, strict=True):
            store.record_artifact(
                digest, len(data), "application/json", str(artifacts.root / digest), True,
                producer_lease=lease,
            )
        active = source.snapshot()
        assert active.counts.active == 1 and active.run_status == "RUNNING"
        assert active.active_tickets[0].stage == "UNSPECIFIED"
        assert active.active_tickets[0].surface_label == "127.0.0.1/api/projects/{…}"
        store.reserve_requests(lease, 1, "request-1")
        store.reserve_model_spend(
            Decimal("0.40"), "model-1", "candidate planning", ticket.id, lease=lease,
        )
        store.settle_model_spend("model-1", Decimal("0.25"))
        await store.record_result(lease, WorkerResult(
            ticket.id, WorkerVerdict.CANDIDATE, evidence_ids=(proof, baseline, control),
            detail=f"narrative_{secret}",
            candidate=candidate,
        ))

    asyncio.run(hunt())
    assert store.submit_candidate(candidate, f"worker_{secret}") is CandidateStatus.NEEDS_VERIFICATION
    pending = source.snapshot()
    assert pending.run_status == "AWAITING_VERIFICATION"
    assert pending.coverage_status == "INCOMPLETE"
    assert pending.phase == "INDEPENDENT_VERIFICATION"
    assert pending.budget.requests_used == 1
    assert pending.budget.spent_usd == Decimal("0.25")
    assert pending.budget.spend_limit_usd == Decimal("1")

    verifier_mission = MissionTicket(
        engagement_id=store.engagement_id, target_url=target_url, persona="bob",
        hypothesis="independent dashboard state fixture", permitted_tools=("http_executor",),
        permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
        success_criterion="controlled effect reproduced", stop_criterion="control disagreement",
        request_budget=1, request_allowlist=(("GET", target_url),),
        prerequisites=(ticket.id,),
    )
    assert store.admit_verifier_ticket(
        candidate.candidate_id, StoredTicket.from_mission(verifier_mission), "fresh-verifier",
    )
    verifier_lease = asyncio.run(store.try_lease(verifier_mission.ticket_id, "fresh-verifier", 10))
    assert verifier_lease is not None
    verifier_raw = (b"verifier proof", b"verifier baseline", b"verifier control")
    vproof, vbaseline, vcontrol = tuple(artifacts.put(part) for part in verifier_raw)
    for digest, data in zip((vproof, vbaseline, vcontrol), verifier_raw, strict=True):
        store.record_artifact(
            digest, len(data), "application/json", str(artifacts.root / digest), True,
            producer_lease=verifier_lease,
        )
    store.record_verification(
        candidate.candidate_id, verifier_lease.owner, CandidateStatus.VERIFIED,
        baseline_artifacts=(vbaseline,), proof_artifacts=(vproof,), control_artifacts=(vcontrol,),
        detail="cold controls reproduced", verifier_lease=verifier_lease,
    )
    drained = source.snapshot()
    assert drained.counts.verified == 1 and drained.counts.active == 0
    assert drained.run_status == "DRAINED"
    assert drained.coverage_status != "COMPLETE"
    assert drained.phase == "INDEPENDENT_VERIFICATION"
    payload = json.dumps(public_payload(drained))
    assert secret not in payload and "private_hypothesis" not in payload
    assert "private/" not in payload and "cold controls reproduced" not in payload
    assert "worker_" not in payload
    assert all(event.kind in {"VERIFICATION_RECORDED", "VERIFIER_TICKET_ADMITTED", "CANDIDATE_SUBMITTED", "WORKER_RESULT",
                              "MODEL_SPEND_SETTLED", "MODEL_SPEND_RESERVED", "REQUESTS_RESERVED",
                              "LEASE_ACQUIRED", "TICKET_ADMITTED", "ENGAGEMENT_ADMITTED"}
               for event in drained.recent_events)

    with psycopg.connect(store.dsn) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(store.schema)))
        conn.execute("""INSERT INTO events(engagement_id,event_type,payload)
                        VALUES (%s,'PHASE_CHANGED',%s)""",
                     (store.engagement_id, Jsonb({"phase": "REPORTING", "secret": secret})))
        conn.execute("""INSERT INTO events(engagement_id,event_type,payload)
                        VALUES (%s,%s,%s)""",
                     (store.engagement_id, f"SECRET_EVENT_{secret}", Jsonb({"secret": secret})))
    reported = source.snapshot()
    assert reported.phase == "REPORTING"
    assert reported.recent_events[0].kind == "OTHER_EVENT"
    assert reported.recent_events[1].phase == "REPORTING"
    assert secret not in json.dumps(public_payload(reported))
    store.stop(f"STOP_SECRET_{secret}")
    assert source.snapshot().run_status == "STOPPED"


def test_observed_workflow_event_stays_mapping_and_snapshot_is_read_only(store: PostgresStore, tmp_path) -> None:
    url = "http://127.0.0.1:12345/api/drafts"
    mission = MissionTicket(
        engagement_id=store.engagement_id, target_url=url, persona="alice",
        hypothesis="Capture authenticated canary workflow", permitted_tools=("http_executor",),
        permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
        success_criterion="observed transition", stop_criterion="control disagreement",
        request_budget=2, request_allowlist=(("GET", url),),
    )
    store.admit_ticket(StoredTicket.from_mission(mission))
    artifacts = ArtifactStore(tmp_path / "mapping-artifacts")
    raw = b"mapping evidence"
    digest = artifacts.put(raw)

    async def map_workflow() -> None:
        lease = await store.try_lease(mission.ticket_id, "mapper", 10)
        assert lease is not None
        store.record_artifact(
            digest, len(raw), "application/json", str(artifacts.root / digest), True,
            producer_lease=lease,
        )
        await store.record_result(lease, WorkerResult(
            mission.ticket_id, WorkerVerdict.OBSERVED, evidence_ids=(digest,),
        ))

    asyncio.run(map_workflow())
    source = PostgresDashboardSource(store)
    count_before = len(store.events())
    snapshot = source.snapshot()
    assert snapshot.phase == "AUTHENTICATED_MAPPING"
    assert snapshot.run_status == "DRAINED"
    assert snapshot.coverage_status == "UNASSESSED"
    assert snapshot.counts.candidates == 0 and snapshot.counts.verified == 0
    assert len(store.events()) == count_before


def test_planner_only_result_does_not_claim_active_testing(store: PostgresStore, tmp_path) -> None:
    url = "http://127.0.0.1:12345/api/projects"
    mission = MissionTicket(
        engagement_id=store.engagement_id, target_url=url, persona="alice",
        hypothesis="Consider a bounded local proposal", permitted_tools=("routerhub_chat",),
        permitted_actions=("reason",), expected_evidence=("synthetic summary",),
        success_criterion="bounded proposal", stop_criterion="no grounded proposal",
        request_budget=1,
    )
    store.admit_ticket(StoredTicket.from_mission(mission))
    source = PostgresDashboardSource(store)
    lease = asyncio.run(store.try_lease(mission.ticket_id, "planner", 10))
    assert lease is not None
    assert source.snapshot().phase != "ACTIVE_TESTING"
    artifacts = ArtifactStore(tmp_path / "planning-artifacts")
    raw = b"synthetic planning summary"
    digest = artifacts.put(raw)
    store.record_artifact(
        digest, len(raw), "application/json", str(artifacts.root / digest), True,
        producer_lease=lease,
    )
    asyncio.run(store.record_result(lease, WorkerResult(
        mission.ticket_id, WorkerVerdict.PLANNED, evidence_ids=(digest,),
    )))
    snapshot = source.snapshot()
    assert snapshot.phase == "RECON"
    assert snapshot.coverage_status == "UNASSESSED"
