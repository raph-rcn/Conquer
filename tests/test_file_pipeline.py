"""Durable, independent proof gates for the isolated file-write fixture."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import subprocess
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import CandidateStatus, EngagementPolicy, TicketStatus
from swarm_harness.file_handling import FileWritePlan
from swarm_harness.file_pipeline import (
    build_file_hunter_mission, build_file_verifier_mission,
    run_local_file_demo,
)
from swarm_harness.file_target import start_file_test_server
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL file pipeline tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def _policy(base: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(base,),
        allowed_personas=("alice", "bob", "unauthenticated", "fixture-controller"),
        allowed_actions=("authenticate", "read", "upload", "cleanup"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=35, max_concurrency=1, allow_mutations=True,
    )


def _plan(target) -> FileWritePlan:
    return FileWritePlan(
        base_url=target.base_url,
        attacker_password=target.credentials.alice_password,
        owner_password=target.credentials.bob_password,
        cleanup_token=target.state.cleanup_token,
        expected_attacker_marker=target.state.alice_marker,
        expected_owner_marker=target.state.bob_marker,
        hunter_canary=b"audit-canary-local-hunter",
    )


def test_exact_missions_and_local_only_scope() -> None:
    with start_file_test_server() as target:
        policy = _policy(target.base_url)
        plan = _plan(target)
        hunter = build_file_hunter_mission(policy, plan)
        verifier = build_file_verifier_mission(policy, plan, hunter)
        assert hunter.ticket_id != verifier.ticket_id
        assert verifier.prerequisites == (hunter.ticket_id,)
        assert hunter.persistent_action and verifier.persistent_action
        assert hunter.resource_locks == verifier.resource_locks
        assert (hunter.request_budget, verifier.request_budget) == (15, 17)
        assert set(hunter.request_allowlist) == {
            ("POST", target.base_url + "/login"),
            ("GET", target.base_url + "/api/me"),
            ("GET", target.base_url + "/api/files/marker.txt"),
            ("POST", target.base_url + "/api/files/upload"),
            ("POST", target.base_url + "/api/files/upload/vulnerable"),
            ("POST", target.base_url + "/__test__/reset-bob-marker"),
        }
        with pytest.raises(ValueError, match="exact local file contract"):
            build_file_verifier_mission(policy, plan, replace(hunter, persona="bob"))
        with pytest.raises(ValueError, match="exact fixture routes"):
            build_file_hunter_mission(policy, replace(plan, candidate_route="/api/files/elsewhere"))
        with pytest.raises(ValueError, match="loopback file fixture"):
            build_file_hunter_mission(policy, replace(plan, base_url="http://example.test"))


def test_file_write_has_durable_fresh_proof_private_report_and_runnable_poc(
    dsn: str, tmp_path: Path,
) -> None:
    demo = run_local_file_demo(dsn, tmp_path / "runs")
    try:
        result = demo.pipeline
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.VERIFIED, result.reason
        assert result.verifier_status is TicketStatus.OBSERVED
        assert result.candidate_id and result.verifier_ticket_id and result.verifier_run_id
        assert result.verifier_ticket_id != result.hunter_ticket_id
        assert result.fresh_verifier_sessions
        assert (result.hunter_requests, result.verifier_requests) == (15, 17)
        assert demo.final_owner_marker == demo.expected_owner_marker
        assert result.report_path == demo.output_dir / "report.md"
        assert stat.S_IMODE(result.report_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(demo.artifact_key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(demo.output_dir.stat().st_mode) == 0o700
        encrypted = tuple((demo.output_dir / "artifacts" / "objects").iterdir())
        assert len(encrypted) == 32
        assert all(path.read_bytes().startswith(b"SAE1") for path in encrypted)
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in encrypted)
        report = result.report_path.read_text()
        assert "exact canary bytes" in report
        assert "code execution" in report
        assert "Runnable local PoC" in report
        script = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        replay = subprocess.run(
            ["bash", "-c", script], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src"},
            text=True, capture_output=True, timeout=20, check=False,
        )
        assert replay.returncode == 0, replay.stderr
        replayed = json.loads(replay.stdout)
        assert replayed["wrong_filename"] == 404
        assert replayed["protected"] == 400
        assert replayed["unauthenticated"] == 401
        assert replayed["owner_before"] != replayed["owner_after"]

        reader = SecureArtifactStore(
            demo.output_dir / "artifacts", key=demo.artifact_key_path.read_bytes(),
        )
        store = PostgresStore(dsn, demo.engagement_id, demo.schema,
                              artifact_reader=reader.get)
        assert store.request_usage() == (32, 35)
        events = store.events()
        assert sum(event["event_type"] == "REQUESTS_RESERVED" for event in events) == 32
        assert any(event["event_type"] == "VERIFIER_TICKET_ADMITTED" for event in events)
        assert any(event["event_type"] == "VERIFICATION_RECORDED"
                   and event["payload"]["outcome"] == "VERIFIED" for event in events)
        with store._connection() as conn:
            proof = conn.execute(
                "SELECT baseline_artifacts, proof_artifacts, control_artifacts FROM verification_runs WHERE run_id=%s",
                (result.verifier_run_id,),
            ).fetchone()
        assert len(proof["baseline_artifacts"]) == 6
        assert len(proof["proof_artifacts"]) == 5
        assert len(proof["control_artifacts"]) == 6
        store.require_verified_run(
            result.candidate_id, result.verifier_run_id, result.verifier_ticket_id,
            baseline_artifacts=proof["baseline_artifacts"],
            proof_artifacts=proof["proof_artifacts"],
            control_artifacts=proof["control_artifacts"],
        )
        with pytest.raises(ValueError, match="verified independent run"):
            store.require_verified_run(
                result.candidate_id, result.verifier_run_id, result.hunter_ticket_id,
                baseline_artifacts=proof["baseline_artifacts"],
                proof_artifacts=proof["proof_artifacts"],
                control_artifacts=proof["control_artifacts"],
            )
        object_path = demo.output_dir / "artifacts" / "objects" / proof["proof_artifacts"][0]
        encrypted_bytes = object_path.read_bytes()
        object_path.write_bytes(encrypted_bytes[:-1] + bytes([encrypted_bytes[-1] ^ 1]))
        with pytest.raises((OSError, ValueError)):
            store.require_verified_run(
                result.candidate_id, result.verifier_run_id, result.verifier_ticket_id,
                baseline_artifacts=proof["baseline_artifacts"],
                proof_artifacts=proof["proof_artifacts"],
                control_artifacts=proof["control_artifacts"],
            )
    finally:
        _drop(dsn, demo.schema)


def test_protected_candidate_has_lease_bound_negative_and_no_report(
    dsn: str, tmp_path: Path,
) -> None:
    demo = run_local_file_demo(
        dsn, tmp_path / "runs", candidate_route="/api/files/upload",
    )
    try:
        result = demo.pipeline
        assert result.hunter_status is TicketStatus.CLEAN, result.reason
        assert result.candidate_status is None and result.verifier_ticket_id is None
        assert result.report_path is None
        assert result.hunter_requests == 15 and result.verifier_requests == 0
        assert demo.final_owner_marker == demo.expected_owner_marker
        store = PostgresStore(dsn, demo.engagement_id, demo.schema)
        assert store.request_usage() == (15, 35)
        kinds = [event["event_type"] for event in store.events()]
        assert "NEGATIVE_PROOF_RECORDED" in kinds
        assert "CANDIDATE_SUBMITTED" not in kinds
    finally:
        _drop(dsn, demo.schema)


def test_wrong_verifier_value_rejects_candidate_without_report(
    dsn: str, tmp_path: Path,
) -> None:
    demo = run_local_file_demo(
        dsn, tmp_path / "runs",
        expected_verifier_canary=b"audit-canary-deliberately-wrong",
    )
    try:
        result = demo.pipeline
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED, result.reason
        assert result.report_path is None
        assert result.verifier_run_id
        assert demo.final_owner_marker == demo.expected_owner_marker
        store = PostgresStore(dsn, demo.engagement_id, demo.schema)
        assert any(event["event_type"] == "VERIFICATION_RECORDED"
                   and event["payload"]["outcome"] == "REJECTED"
                   for event in store.events())
    finally:
        _drop(dsn, demo.schema)


def test_failed_cleanup_quarantines_file_lock_and_no_candidate(
    dsn: str, tmp_path: Path,
) -> None:
    demo = run_local_file_demo(dsn, tmp_path / "runs", invalid_cleanup_token=True)
    try:
        result = demo.pipeline
        assert result.hunter_status is TicketStatus.INCOMPLETE, result.reason
        assert result.candidate_status is None and result.report_path is None
        assert demo.final_owner_marker != demo.expected_owner_marker
        store = PostgresStore(dsn, demo.engagement_id, demo.schema)
        with store._connection() as conn:
            locks = conn.execute(
                "SELECT lock_key, quarantined FROM resource_leases WHERE ticket_id=%s",
                (result.hunter_ticket_id,),
            ).fetchall()
            candidate_count = conn.execute(
                "SELECT count(*) AS n FROM candidates WHERE engagement_id=%s",
                (demo.engagement_id,),
            ).fetchone()["n"]
        assert len(locks) == 4 and all(row["quarantined"] for row in locks)
        assert candidate_count == 0
        assert store.request_usage() == (14, 35)
    finally:
        _drop(dsn, demo.schema)


def test_lease_loss_after_write_quarantines_ambiguous_effect(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = PostgresStore.heartbeat
    calls = 0

    async def lose_after_write(self, lease, seconds):
        nonlocal calls
        if lease.owner == "local-file-hunter":
            calls += 1
            if calls >= 12:
                return False
        return await original(self, lease, seconds)

    monkeypatch.setattr(PostgresStore, "heartbeat", lose_after_write)
    demo = run_local_file_demo(dsn, tmp_path / "runs")
    try:
        result = demo.pipeline
        assert calls >= 12
        assert result.hunter_status is TicketStatus.INCOMPLETE
        assert result.candidate_status is None and result.report_path is None
        assert demo.final_owner_marker != demo.expected_owner_marker
        store = PostgresStore(dsn, demo.engagement_id, demo.schema)
        assert store.request_usage() == (11, 35)
        with store._connection() as conn:
            locks = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE ticket_id=%s",
                (result.hunter_ticket_id,),
            ).fetchall()
        assert len(locks) == 4 and all(row["quarantined"] for row in locks)
    finally:
        _drop(dsn, demo.schema)
