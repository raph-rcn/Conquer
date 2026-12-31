"""Durable, independent proof gates for the isolated race fixture."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import CandidateStatus, EngagementPolicy, TicketStatus
from swarm_harness.race_pipeline import (
    build_race_hunter_mission, build_race_verifier_mission,
    render_persisted_local_race_report, run_local_race_demo, run_local_race_pipeline,
)
from swarm_harness.race_target import start_race_target
from swarm_harness.race_testing import RacePlan
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


def _policy(base: str, engagement_id: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=(base,),
        allowed_personas=("alice",),
        allowed_actions=("authenticate", "read", "redeem", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=30,
        max_concurrency=2,
        allow_mutations=True,
    )


@pytest.fixture
def durable_store():
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = f"race_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        yield dsn, schema
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_missions_are_distinct_exact_scope_and_local_only() -> None:
    with start_race_target() as target:
        policy = _policy(target.base_url, str(uuid4()))
        plan = RacePlan(target.base_url, target.state.password, target.state.fixture_token)
        hunter = build_race_hunter_mission(policy, plan)
        verifier = build_race_verifier_mission(policy, plan, hunter)
        assert hunter.ticket_id != verifier.ticket_id
        assert verifier.prerequisites == (hunter.ticket_id,)
        assert hunter.persistent_action and verifier.persistent_action
        assert hunter.resource_locks == verifier.resource_locks
        assert hunter.request_budget == 11 and verifier.request_budget == 12
        assert hunter.request_allowlist == verifier.request_allowlist
        assert set(hunter.request_allowlist) == {
            ("POST", target.base_url + "/login"),
            ("GET", target.base_url + "/api/me"),
            ("GET", target.base_url + "/api/claims"),
            ("POST", target.base_url + "/api/redeem/protected"),
            ("POST", target.base_url + "/api/redeem/vulnerable"),
            ("POST", target.base_url + "/__test__/reset"),
        }
        with pytest.raises(ValueError, match="local credit canary route"):
            build_race_hunter_mission(policy, replace(plan, candidate_path="/api/redeem/protected"))


def test_postgres_race_candidate_requires_fresh_independent_verification(
    durable_store: tuple[str, str], tmp_path: Path,
) -> None:
    dsn, schema = durable_store
    with start_race_target() as target:
        policy = _policy(target.base_url, str(uuid4()))
        plan = RacePlan(target.base_url, target.state.password, target.state.fixture_token)
        artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
        store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
        hunter = build_race_hunter_mission(policy, plan)

        result = asyncio.run(run_local_race_pipeline(
            store, policy, plan, artifacts, hunter_mission=hunter,
            hunter_worker="race-hunter-a", verifier_worker="race-verifier-b",
        ))

        assert result.candidate_status is CandidateStatus.VERIFIED, result.reason
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.verifier_status is TicketStatus.OBSERVED
        assert result.verifier_ticket_id and result.verifier_ticket_id != result.hunter_ticket_id
        assert result.candidate_id and result.verifier_run_id
        assert result.fresh_verifier_session
        assert (result.hunter_requests, result.verifier_requests) == (11, 12)
        assert store.request_usage() == (23, policy.max_requests)
        assert target.state.snapshot() == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}

        with store._connection() as conn:
            rows = conn.execute(
                """SELECT c.hunter_worker_id, a.verifier_worker_id,
                          r.verifier_ticket_id, r.verifier_lease_id, r.outcome,
                          r.baseline_artifacts, r.proof_artifacts, r.control_artifacts
                   FROM candidates c JOIN verification_assignments a ON a.candidate_id=c.candidate_id
                   JOIN verification_runs r ON r.candidate_id=c.candidate_id
                   WHERE c.candidate_id=%s""", (result.candidate_id,),
            ).fetchall()
            assert len(rows) == 1
            proof = rows[0]
            assert proof["hunter_worker_id"] == "race-hunter-a"
            assert proof["verifier_worker_id"] == "race-verifier-b"
            assert proof["verifier_ticket_id"] == result.verifier_ticket_id
            assert proof["verifier_lease_id"] and proof["outcome"] == CandidateStatus.VERIFIED
            assert len(proof["baseline_artifacts"]) == 3  # Login, identity, zero state.
            assert len(proof["proof_artifacts"]) == 3
            assert len(proof["control_artifacts"]) == 6  # Fresh unauth, protected pair, state and cleanup.
            charged = conn.execute(
                "SELECT count(*) AS n FROM request_reservations WHERE engagement_id=%s",
                (policy.engagement_id,),
            ).fetchone()["n"]
            assert charged == 23

        store.require_verified_run(
            result.candidate_id, result.verifier_run_id, result.verifier_ticket_id,
            baseline_artifacts=proof["baseline_artifacts"],
            proof_artifacts=proof["proof_artifacts"],
            control_artifacts=proof["control_artifacts"],
        )
        with pytest.raises(ValueError, match="verified local candidate|verified independent run"):
            render_persisted_local_race_report(
                store, artifacts, result.candidate_id, str(uuid4()), result.verifier_ticket_id,
            )
        kinds = [event["event_type"] for event in store.events()]
        assert kinds.count("REQUESTS_RESERVED") == 23
        assert kinds.count("LEASE_ACQUIRED") == 2
        assert kinds.count("VERIFICATION_RECORDED") == 1


def test_cleanup_uncertainty_quarantines_hunter_and_cannot_create_candidate(
    durable_store: tuple[str, str], tmp_path: Path,
) -> None:
    dsn, schema = durable_store
    with start_race_target() as target:
        policy = _policy(target.base_url, str(uuid4()))
        # A wrong fixture-only reset token leaves the actual canary mutation
        # behind, so the persistent ticket must remain quarantined.
        plan = RacePlan(target.base_url, target.state.password, "wrong-fixture-token")
        artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
        store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
        result = asyncio.run(run_local_race_pipeline(
            store, policy, plan, artifacts,
        ))
        assert result.candidate_status is None
        assert result.hunter_status is TicketStatus.INCOMPLETE
        assert result.verifier_ticket_id is None and result.verifier_requests == 0
        assert result.hunter_requests == 11
        assert "cleanup" in result.reason
        assert store.request_usage() == (11, policy.max_requests)
        assert target.state.snapshot() == {"balance": 75, "protected_claims": 1, "vulnerable_claims": 2}
        with store._connection() as conn:
            held = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE ticket_id=%s",
                (result.hunter_ticket_id,),
            ).fetchall()
            assert len(held) == 3 and all(row["quarantined"] for row in held)
            count = conn.execute(
                "SELECT count(*) AS n FROM candidates WHERE engagement_id=%s",
                (policy.engagement_id,),
            ).fetchone()["n"]
            assert count == 0


def test_fresh_demo_keeps_login_evidence_encrypted_with_separate_private_key(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    demo = run_local_race_demo(dsn, tmp_path / "private-runs")
    try:
        assert demo.pipeline.candidate_status is CandidateStatus.VERIFIED
        assert demo.final_state == {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}
        assert demo.output_dir.stat().st_mode & 0o777 == 0o700
        assert demo.artifact_key_path.stat().st_mode & 0o777 == 0o600
        assert demo.artifact_key_path.parent == demo.output_dir
        objects = tuple((demo.output_dir / "artifacts" / "objects").iterdir())
        assert len(objects) >= 20  # Content addressing may deduplicate identical captures.
        assert all(path.read_bytes().startswith(b"SAE1") for path in objects)
        assert all(path.stat().st_mode & 0o777 == 0o600 for path in objects)
        assert demo.report_path is not None and demo.report_path.is_file()
        assert demo.report_path.stat().st_mode & 0o777 == 0o600
        report = demo.report_path.read_text()
        assert "## Proof" in report and "## Runnable local PoC" in report
        assert "(0,0,0) → (25,1,0) → (75,1,2) → (0,0,0)" in report
        assert "HTTP 401" in report and "HTTP 200 and 409" in report
        assert "access_token" not in report and "Bearer " not in report
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(demo.schema)))


def test_uncertain_cleanup_writes_no_report(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    demo = run_local_race_demo(dsn, tmp_path / "private-runs", invalid_cleanup_token=True)
    try:
        assert demo.pipeline.hunter_status is TicketStatus.INCOMPLETE
        assert demo.pipeline.candidate_status is None
        assert demo.report_path is None
        assert not (demo.output_dir / "report.md").exists()
        assert demo.final_state == {"balance": 75, "protected_claims": 1, "vulnerable_claims": 2}
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(demo.schema)))


def test_verifier_cleanup_uncertainty_keeps_candidate_unverified_and_lock_held(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    demo = run_local_race_demo(
        dsn, tmp_path / "private-runs", invalid_verifier_cleanup_token=True,
    )
    try:
        assert demo.pipeline.hunter_status is TicketStatus.CANDIDATE
        assert demo.pipeline.verifier_status is TicketStatus.INCOMPLETE
        assert demo.pipeline.candidate_status is CandidateStatus.NEEDS_VERIFICATION
        assert (demo.pipeline.hunter_requests, demo.pipeline.verifier_requests) == (11, 12)
        assert demo.pipeline.verifier_run_id is None and demo.report_path is None
        assert not (demo.output_dir / "report.md").exists()
        assert demo.final_state == {"balance": 75, "protected_claims": 1, "vulnerable_claims": 2}
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {} ").format(sql.Identifier(demo.schema)))
            held = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE ticket_id=%s",
                (demo.pipeline.verifier_ticket_id,),
            ).fetchall()
            assert len(held) == 3 and all(item[0] for item in held)
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(demo.schema)))
