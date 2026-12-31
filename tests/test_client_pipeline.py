"""Durable, local-only browser XSS proof with fresh independent controls."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import json

import psycopg
from psycopg import sql
import pytest

from swarm_harness.client_pipeline import _audit_fixture_traffic, run_local_client_pipeline
from swarm_harness.client_side import find_chrome
from swarm_harness.client_target import BrowserExchange
from swarm_harness.contracts import CandidateStatus, TicketStatus
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL client pipeline tests")
    if find_chrome() is None:
        pytest.skip("headless Chrome is required for client pipeline tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_local_browser_pipeline_records_fresh_verifier_controls_and_cleanup(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_local_client_pipeline(dsn, tmp_path)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.VERIFIED
        assert result.verifier_ticket_id and result.verifier_ticket_id != result.hunter_ticket_id
        assert result.report_path is not None and result.cleanup_confirmed
        assert result.requests_reserved == result.request_limit == 40
        assert 0 < result.target_requests_observed <= result.requests_reserved
        assert stat.S_IMODE(result.report_path.stat().st_mode) == 0o600
        assert stat.S_IMODE((result.report_path.parent / "artifact-key.bin").stat().st_mode) == 0o600
        report = result.report_path.read_text()
        assert "same-origin canary request as Alice" in report
        assert "No credential theft, account takeover" in report
        assert "not under the general worker egress boundary" in report
        command = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        replay = subprocess.run(
            ["bash", "-c", command], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src"},
            capture_output=True, text=True, timeout=30, check=False,
        )
        assert replay.returncode == 0, replay.stderr
        assert replay.stdout.startswith("VERIFIED ")
        assert replay.stdout.rstrip().endswith(" 1")

        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
        assert any(item["event_type"] == "VERIFIER_TICKET_ADMITTED" for item in events)
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "VERIFIED" for item in events)
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            rows = conn.execute(
                "SELECT a.storage_ref,p.ticket_id,p.worker_id FROM artifacts a "
                "JOIN artifact_provenance p ON p.engagement_id=a.engagement_id AND p.sha256=a.sha256 "
                "WHERE a.engagement_id=%s", (result.engagement_id,),
            ).fetchall()
            reservations = conn.execute(
                "SELECT ticket_id,sum(count) FROM request_reservations WHERE engagement_id=%s "
                "GROUP BY ticket_id", (result.engagement_id,),
            ).fetchall()
            verification = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id,outcome FROM verification_runs",
            ).fetchone()
        assert rows
        assert verification == (result.verifier_ticket_id, "independent-local-browser-verifier", "VERIFIED")
        assert dict(reservations) == {result.hunter_ticket_id: 20, result.verifier_ticket_id: 20}
        assert any(row[1] == result.hunter_ticket_id for row in rows)
        assert any(row[1] == result.verifier_ticket_id for row in rows)
        for storage_ref, _, _ in rows:
            ciphertext = Path(storage_ref).read_bytes()
            assert b"Bearer " not in ciphertext and b"/__canary" not in ciphertext
    finally:
        _drop(dsn, result.schema)


def test_protected_renderer_is_a_recorded_negative_without_report(dsn: str, tmp_path: Path) -> None:
    result = run_local_client_pipeline(dsn, tmp_path, protected_renderer=True)
    try:
        assert result.hunter_status is TicketStatus.CLEAN
        assert result.candidate_status is None
        assert result.verifier_ticket_id is None and result.report_path is None
        assert result.cleanup_confirmed
        assert result.requests_reserved == 20
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
        assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            proof = conn.execute(
                "SELECT control_artifacts,tested_artifacts FROM negative_proofs",
            ).fetchone()
        assert proof is not None
        controls, tested = proof
        assert len(set(controls + tested)) == len(controls + tested)
        root = result.report_path.parent if result.report_path else tmp_path / result.schema
        evidence = SecureArtifactStore(
            root / "artifacts", key=(root / "artifact-key.bin").read_bytes(),
        )
        assert any(
            json.loads(evidence.get(ref)).get("path") == "/inbox/safe"
            for ref in controls if evidence.get(ref).lstrip().startswith(b"{")
        )
    finally:
        _drop(dsn, result.schema)


def test_fresh_verifier_rejects_later_protected_renderer(dsn: str, tmp_path: Path) -> None:
    result = run_local_client_pipeline(dsn, tmp_path, renderer_fixed_after_hunt=True)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED
        assert result.verifier_ticket_id is not None and result.report_path is None
        assert result.cleanup_confirmed
        assert result.requests_reserved == 40
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "REJECTED" for item in events)
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            row = conn.execute(
                "SELECT baseline_artifacts,proof_artifacts,control_artifacts FROM verification_runs",
            ).fetchone()
        assert row is not None and all(row)
    finally:
        _drop(dsn, result.schema)


def test_fixed_route_audit_rejects_unexpected_browser_target_request() -> None:
    unexpected = BrowserExchange("GET", "/outside", (), b"", 200, (), b"")
    with pytest.raises(ValueError, match="escaped the fixed route set"):
        _audit_fixture_traffic((unexpected,), nonce="nonce", message_id="msg-1")
