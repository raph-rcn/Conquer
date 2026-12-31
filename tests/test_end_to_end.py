"""Full local policy -> worker -> candidate -> independent verifier -> report proof."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import CandidateStatus, EngagementPolicy, MissionTicket, Observation, TicketStatus
from swarm_harness.coordination import DynamicCoordinator, RunState
from swarm_harness.local_hunter import LocalAuthzHunter, LocalHunterConfig
from swarm_harness.local_target import start_test_server
from swarm_harness.report import render_local_access_report
from swarm_harness.storage import PostgresStore, StoredTicket, migrate
from swarm_harness.verification import (
    CrossTenantReadPlan, build_cross_tenant_verifier_mission, verify_cross_tenant_read,
)


def test_postgres_backed_local_authorization_slice(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = f"test_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id,
                allowed_origins=(base,),
                allowed_personas=("alice", "bob", "unauthenticated"),
                allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=30,
                max_concurrency=2,
                allow_mutations=True,
            )
            mission = MissionTicket(
                engagement_id=engagement_id,
                target_url=f"{base}/api/projects/project-a/vulnerable",
                persona="bob",
                hypothesis="Bob can read Alice's private project",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read"),
                expected_evidence=("raw_http", "identity", "ownership", "controls"),
                success_criterion="Exact owner canary returned to Bob",
                stop_criterion="Any control disagreement or budget exhaustion",
                request_budget=10,
                request_allowlist=(
                    ("POST", f"{base}/login"),
                    ("GET", f"{base}/api/me"),
                    ("GET", f"{base}/api/projects/project-b"),
                    ("GET", f"{base}/api/projects/missing-control/vulnerable"),
                    ("GET", f"{base}/api/projects/project-a"),
                    ("GET", f"{base}/api/projects/project-a/vulnerable"),
                ),
                resource_locks=("account:bob", "object:project-a"),
            )
            store = PostgresStore(dsn, engagement_id, schema)
            store.admit_engagement(policy)
            store.admit_ticket(StoredTicket.from_mission(mission, max_cost_usd=Decimal("0")))
            artifacts = ArtifactStore(tmp_path / "artifacts")

            def reserve_hunt(lease, _ticket, _method, _url, _action):
                store.reserve_requests(lease, 1, str(uuid4()))

            def record_hunt_artifact(lease, digest: str, length: int) -> None:
                store.record_artifact(
                    digest, length, "application/json", str(artifacts.root / digest), False,
                    producer_lease=lease,
                )

            def record_negative_proof(lease, baseline, controls, tested) -> None:
                store.record_negative_proof(
                    lease, baseline_artifacts=baseline, control_artifacts=controls,
                    tested_artifacts=tested,
                )

            hunter = LocalAuthzHunter(
                policy, mission, artifacts,
                LocalHunterConfig(base, target.credentials.bob_password, target.state.alice_canary),
                reserve_request=reserve_hunt,
                record_artifact=record_hunt_artifact,
                record_negative_proof=record_negative_proof,
            )
            coordinator = DynamicCoordinator(
                store, hunter, owner="hunter-local", max_workers=2,
                max_spend_usd=Decimal("0"), lease_seconds=20,
            )
            summary = asyncio.run(coordinator.run_until_idle())
            assert summary.state is RunState.DRAINED and summary.candidates == 1
            assert store.ticket_status(mission.ticket_id) is TicketStatus.CANDIDATE
            candidate = hunter.candidate_for(mission.ticket_id)
            assert candidate is not None
            assert store.submit_candidate(candidate, "hunter-local") is CandidateStatus.NEEDS_VERIFICATION
            store.record_observation(Observation(
                engagement_id=engagement_id, ticket_id=mission.ticket_id,
                persona="bob", source="local_http",
                artifact_sha256=candidate.proof_artifacts[0],
                summary="Bob received Alice-owned canary", confidence="observed",
            ))

            plan = CrossTenantReadPlan(
                base_url=base, owner_persona="alice", attacker_persona="bob",
                owner_tenant="tenant-a", attacker_tenant="tenant-b",
                owner_object_id="project-a", attacker_object_id="project-b",
                expected_owner_canary=target.state.alice_canary,
                owner_password=target.credentials.alice_password,
                attacker_password=target.credentials.bob_password,
                wrong_object_id="missing-verifier-control",
            )
            verifier_mission = build_cross_tenant_verifier_mission(policy, plan, mission)
            assert store.admit_verifier_ticket(
                candidate.candidate_id, StoredTicket.from_mission(verifier_mission),
                "independent-local-verifier",
            )
            verifier_lease = asyncio.run(store.try_lease(
                verifier_mission.ticket_id, "independent-local-verifier", 30,
            ))
            assert verifier_lease is not None

            def reserve_verifier(_ticket, method, url, _action):
                assert (method, url) in verifier_mission.request_allowlist
                store.reserve_requests(verifier_lease, 1, str(uuid4()))

            result = verify_cross_tenant_read(
                candidate, policy, plan, mission, reserve_verifier,
                verifier_ticket_id=verifier_mission.ticket_id,
            )
            assert result.status is CandidateStatus.VERIFIED
            refs: dict[str, str] = {}
            for step in result.steps:
                raw = step.exchange.artifact_bytes()
                digest = artifacts.put(raw)
                store.record_artifact(
                    digest, len(raw), "application/json", str(artifacts.root / digest), False,
                    producer_lease=verifier_lease,
                )
                refs[step.name] = digest
            store.record_verification(
                candidate.candidate_id, verifier_lease.owner, result.status,
                baseline_artifacts=(refs["owner_baseline"], refs["attacker_baseline"]),
                proof_artifacts=(refs["candidate_read"],),
                control_artifacts=(refs["wrong_object_control"], refs["unauthenticated_control"], refs["protected_route_control"]),
                detail=result.reason,
                verifier_lease=verifier_lease,
            )
            assert store.candidate_status(candidate.candidate_id) is CandidateStatus.VERIFIED
            report = render_local_access_report(candidate, result)
            assert target.state.alice_canary in report
            assert "Other vulnerability classes require" in report
            assert store.request_usage() == (16, 30)
            event_types = [event["event_type"] for event in store.events()]
            assert "CANDIDATE_SUBMITTED" in event_types and "VERIFICATION_RECORDED" in event_types
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
