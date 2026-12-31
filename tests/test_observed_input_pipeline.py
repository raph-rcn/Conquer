"""Observed-source admission and independent input proof on randomized fixtures."""

from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import stat
import subprocess
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import CandidateStatus, TicketStatus
import swarm_harness.observed_input_pipeline as observed_pipeline
from swarm_harness.observed_input_pipeline import run_observed_input_pipeline
from swarm_harness.observed_input_target import (
    InputBoundaryBehavior, ObservedInputCase, start_observed_input_target,
)
from swarm_harness.storage import PostgresStore


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for observed input PostgreSQL tests")
    return value


def _schema() -> str:
    return "observed_input_test_" + uuid4().hex


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize("seed", [7, 31])
def test_randomized_observed_input_proves_exact_foreign_record_and_fresh_sessions(
    dsn: str, tmp_path: Path, seed: int,
) -> None:
    schema = _schema()
    try:
        with start_observed_input_target(ObservedInputCase.fresh(seed)) as target:
            result = run_observed_input_pipeline(
                target.access, dsn=dsn, output_dir=tmp_path, schema=schema,
            )
            assert result.input_ticket_id and result.verifier_ticket_id
            assert result.input_status is TicketStatus.CANDIDATE
            assert result.candidate_status is CandidateStatus.VERIFIED
            assert result.report_path and result.report_path.is_file()
            assert result.requests_reserved == 26 and result.request_limit == 28
            assert target.state.foreign_effects == 2  # hunter and fresh verifier
            paths = [item.path for item in target.state.requests]
            assert target.state.candidate_path in paths
            assert target.state.protected_path in paths
            assert target.state.record_prefix + "/" + target.state.case.owner_record_id in paths
            assert stat.S_IMODE(result.report_path.stat().st_mode) == 0o600
            assert stat.S_IMODE((result.report_path.parent / "artifact-key.bin").stat().st_mode) == 0o600
            report = result.report_path.read_text()
            assert target.access.expected_owner_canary in report
            assert target.state.candidate_path in report and target.state.protected_path in report
            assert "No external target or generic injection coverage" in report

            store = PostgresStore(dsn, result.engagement_id, schema)
            events = store.events()
            derived = [event for event in events if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
            freshness = [event for event in events
                         if event["event_type"] == "OBSERVED_INPUT_SESSION_FRESHNESS_CONFIRMED"]
            verified = [event for event in events if event["event_type"] == "VERIFICATION_RECORDED"]
            assert len(derived) == len(freshness) == len(verified) == 1
            assert set(derived[0]["payload"]["source_evidence"]) == set(result.source_ticket_ids)
            decision = derived[0]["payload"]["controller_decision"]
            assert decision["kind"] == "INPUT_BOUNDARY"
            assert decision["estimated_requests"] == 11
            assert set(decision["source_artifact_ids"]) == {
                ref for refs in derived[0]["payload"]["source_evidence"].values()
                for ref in refs
            }
            assert verified[0]["payload"]["outcome"] == "VERIFIED"
            assert len(freshness[0]["payload"]["source_refs"]) == 2
            assert len(freshness[0]["payload"]["verifier_refs"]) == 11
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
                provenance = conn.execute(
                    "SELECT count(DISTINCT lease_id) FROM artifact_provenance WHERE engagement_id=%s",
                    (result.engagement_id,),
                ).fetchone()[0]
                assignment = conn.execute(
                    "SELECT verifier_ticket_id,verifier_worker_id,outcome FROM verification_runs",
                ).fetchone()
                reservations = conn.execute(
                    "SELECT ticket_id,sum(count) FROM request_reservations WHERE engagement_id=%s GROUP BY ticket_id",
                    (result.engagement_id,),
                ).fetchall()
            assert provenance == 4
            assert assignment == (result.verifier_ticket_id, "independent-observed-input-verifier", "VERIFIED")
            assert dict(reservations)[result.input_ticket_id] == 11
            assert dict(reservations)[result.verifier_ticket_id] == 11
            assert all(dict(reservations)[source_id] == 2 for source_id in result.source_ticket_ids)

            if seed == 7:
                command = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
                repo = Path(__file__).resolve().parents[1]
                replay = subprocess.run(
                    ["bash", "-c", command], cwd=repo,
                    env={**os.environ, "TEST_DATABASE_URL": dsn,
                         "PATH": str(repo / ".venv" / "bin") + ":" + os.environ["PATH"]},
                    capture_output=True, text=True, timeout=60, check=False,
                )
                assert replay.returncode == 0, replay.stderr
                assert replay.stdout.startswith("VERIFIED ")
    finally:
        _drop(dsn, schema)


@pytest.mark.parametrize(
    ("behavior", "status", "candidate_status", "requests"),
    (
        (InputBoundaryBehavior.PROTECTED, TicketStatus.CLEAN, None, 15),
        (InputBoundaryBehavior.DECOY, TicketStatus.BLOCKED, None, 13),
        (InputBoundaryBehavior.TRANSIENT, TicketStatus.CANDIDATE, CandidateStatus.REJECTED, 26),
    ),
)
def test_falsifying_variants_suppress_report(
    dsn: str, tmp_path: Path, behavior: InputBoundaryBehavior,
    status: TicketStatus, candidate_status: CandidateStatus | None, requests: int,
) -> None:
    schema = _schema()
    try:
        with start_observed_input_target(ObservedInputCase.fresh(18, behavior)) as target:
            result = run_observed_input_pipeline(
                target.access, dsn=dsn, output_dir=tmp_path, schema=schema,
            )
            assert result.input_status is status
            assert result.candidate_status is candidate_status
            assert result.report_path is None
            assert result.requests_reserved == requests
            events = PostgresStore(dsn, result.engagement_id, schema).events()
            if behavior is InputBoundaryBehavior.PROTECTED:
                assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
            if behavior is InputBoundaryBehavior.TRANSIENT:
                assert any(item["event_type"] == "VERIFICATION_RECORDED"
                           and item["payload"]["outcome"] == "REJECTED" for item in events)
                assert target.state.foreign_effects == 2
            else:
                assert not any(item["event_type"] == "VERIFICATION_RECORDED" for item in events)
    finally:
        _drop(dsn, schema)


def test_store_freshness_gate_still_blocks_verified_if_handler_skips_precommit(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema = _schema()
    monkeypatch.setattr(PostgresStore, "require_fresh_observed_input_sessions", lambda *_a, **_kw: None)
    try:
        with start_observed_input_target(ObservedInputCase.fresh(27)) as target:
            result = run_observed_input_pipeline(
                target.access, dsn=dsn, output_dir=tmp_path, schema=schema,
            )
            assert result.input_status is TicketStatus.CANDIDATE
            assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
            assert result.report_path is None
            events = PostgresStore(dsn, result.engagement_id, schema).events()
            assert not any(item["event_type"] == "VERIFICATION_RECORDED" for item in events)
    finally:
        _drop(dsn, schema)


def test_same_lease_forged_false_control_cannot_become_verified(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema = _schema()
    original = observed_pipeline._verify_input

    def forged(*args, **kwargs):
        result = original(*args, **kwargs)
        if result.status is not CandidateStatus.VERIFIED:
            return result
        lease, store, artifacts = args[4], args[5], args[6]
        original_step = next(step for step in result.steps if step.name == "false_predicate_control")
        changed_exchange = replace(original_step.exchange, response_body=b'[{"id":"forged-control"}]')
        raw = changed_exchange.artifact_bytes()
        digest = artifacts.put(raw)
        store.record_artifact(
            digest, len(raw), "application/json", str(artifacts.objects / digest),
            False, producer_lease=lease,
        )
        changed_steps = tuple(
            replace(step, artifact_sha256=digest, exchange=changed_exchange)
            if step.name == "false_predicate_control" else step
            for step in result.steps
        )
        return replace(result, steps=changed_steps)

    monkeypatch.setattr(observed_pipeline, "_verify_input", forged)
    try:
        with start_observed_input_target(ObservedInputCase.fresh(28)) as target:
            result = run_observed_input_pipeline(
                target.access, dsn=dsn, output_dir=tmp_path, schema=schema,
            )
            assert result.input_status is TicketStatus.CANDIDATE
            assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
            assert result.report_path is None
            events = PostgresStore(dsn, result.engagement_id, schema).events()
            assert not any(item["event_type"] == "VERIFICATION_RECORDED" for item in events)
            assert not any(item["event_type"] == "OBSERVED_INPUT_SESSION_FRESHNESS_CONFIRMED" for item in events)
    finally:
        _drop(dsn, schema)


def test_wrong_operator_canary_and_nonloopback_access_fail_closed(
    dsn: str, tmp_path: Path,
) -> None:
    schema = _schema()
    try:
        with start_observed_input_target(ObservedInputCase.fresh(39)) as target:
            with pytest.raises(ValueError, match="direct loopback fixture"):
                run_observed_input_pipeline(
                    replace(target.access, base_url="https://example.invalid"),
                    dsn=dsn, output_dir=tmp_path,
                )
            wrong = replace(target.access, expected_owner_canary="controlled-wrong-value")
            result = run_observed_input_pipeline(
                wrong, dsn=dsn, output_dir=tmp_path, schema=schema,
            )
            assert result.input_status is TicketStatus.BLOCKED
            assert result.candidate_status is None and result.report_path is None
    finally:
        _drop(dsn, schema)


def test_durable_source_admission_rejects_unaccepted_artifact(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema = _schema()
    original = PostgresStore.admit_evidence_derived_ticket

    def forged(self, ticket, source_evidence, **kwargs):
        changed = dict(source_evidence)
        first = next(iter(changed))
        changed[first] = ("0" * 64,)
        return original(self, ticket, changed, **kwargs)

    monkeypatch.setattr(PostgresStore, "admit_evidence_derived_ticket", forged)
    try:
        with start_observed_input_target(ObservedInputCase.fresh(55)) as target:
            with pytest.raises(ValueError, match="selected decision disagrees with observed ticket and source"):
                run_observed_input_pipeline(
                    target.access, dsn=dsn, output_dir=tmp_path, schema=schema,
                )
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            count = conn.execute("SELECT count(*) FROM tickets").fetchone()[0]
        assert count == 2
    finally:
        _drop(dsn, schema)
