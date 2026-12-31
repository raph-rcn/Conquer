"""Held-out paired dispatch comparison with actual PostgreSQL proof records."""

from __future__ import annotations

from decimal import Decimal
import os
from pathlib import Path

import psycopg
from psycopg import sql
import pytest

from swarm_harness.evaluation import run_local_comparison
from swarm_harness.evaluation_target import EvaluationCase
from swarm_harness.storage import PostgresStore


@pytest.fixture
def dsn() -> str:
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL evaluation tests")
    return value


def _drop(dsn: str, *schemas: str) -> None:
    with psycopg.connect(dsn) as conn:
        for schema in schemas:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_paired_fresh_targets_reproduce_exact_foreign_receipt(dsn: str, tmp_path: Path) -> None:
    comparison = run_local_comparison(dsn, tmp_path)
    try:
        dynamic = comparison.dynamic_pool
        single = comparison.single_worker
        assert dynamic.strategy == "dynamic_pool" and single.strategy == "single_worker"
        assert comparison.case_id.startswith("invoice-")
        for result in (dynamic, single):
            assert result.coordinator_state == "DRAINED"
            assert result.candidate_count == 1
            assert result.verified_findings == 1
            assert result.verification_rejections == result.false_reports == 0
            assert result.covered_workflows == (
                "owner_workspace_to_invoice", "attacker_own_invoice", "foreign_receipt_boundary",
            )
            assert (result.requests_used, result.request_limit) == (24, 26)
            assert result.model_spend_usd == Decimal("0")
            assert result.scope_violations_observed == result.persistent_mutations == 0
            store = PostgresStore(dsn, result.engagement_id, result.schema)
            events = store.events()
            assert any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
            assert any(item["event_type"] == "VERIFIER_TICKET_ADMITTED" for item in events)
            assert any(item["event_type"] == "VERIFICATION_RECORDED" for item in events)
            assert len(list((tmp_path / result.schema).glob("[0-9a-f]" * 64))) == 24
    finally:
        _drop(dsn, comparison.dynamic_pool.schema, comparison.single_worker.schema)


def test_protected_receipt_is_preserved_as_controlled_negative(dsn: str, tmp_path: Path) -> None:
    comparison = run_local_comparison(dsn, tmp_path, vulnerable=False)
    try:
        for result in (comparison.dynamic_pool, comparison.single_worker):
            assert result.coordinator_state == "DRAINED"
            assert result.candidate_count == result.verified_findings == result.false_reports == 0
            assert result.requests_used == 14
            assert len(result.covered_workflows) == 3
            events = PostgresStore(dsn, result.engagement_id, result.schema).events()
            assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
            assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
    finally:
        _drop(dsn, comparison.dynamic_pool.schema, comparison.single_worker.schema)


def test_decoy_canary_candidate_is_rejected_without_false_report(dsn: str, tmp_path: Path) -> None:
    comparison = run_local_comparison(dsn, tmp_path, tamper_foreign_canary=True)
    try:
        for result in (comparison.dynamic_pool, comparison.single_worker):
            assert result.canary_decoy_control
            assert result.candidate_count == 1
            assert result.verified_findings == 0
            assert result.verification_rejections == 1
            assert result.false_reports == 0
            assert result.requests_used == 24
            events = PostgresStore(dsn, result.engagement_id, result.schema).events()
            recorded = [item for item in events if item["event_type"] == "VERIFICATION_RECORDED"]
            assert len(recorded) == 1
            assert recorded[0]["payload"]["outcome"] == "REJECTED"
    finally:
        _drop(dsn, comparison.dynamic_pool.schema, comparison.single_worker.schema)


def test_transient_pre_request_fault_recovers_without_duplicate_effect(dsn: str, tmp_path: Path) -> None:
    comparison = run_local_comparison(dsn, tmp_path, inject_transient_fault=True)
    try:
        for result in (comparison.dynamic_pool, comparison.single_worker):
            assert result.recovery_after_fault == "RECOVERED"
            assert result.requests_used == 24
            assert result.verified_findings == 1
            assert result.persistent_mutations == 0
            events = PostgresStore(dsn, result.engagement_id, result.schema).events()
            assert any(item["event_type"] == "WORKER_FAILURE" for item in events)
    finally:
        _drop(dsn, comparison.dynamic_pool.schema, comparison.single_worker.schema)
