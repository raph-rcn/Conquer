"""Matched approval cases use fresh randomized routes and the same bounds."""

from __future__ import annotations

from decimal import Decimal
import os
from pathlib import Path

import psycopg
from psycopg import sql
import pytest

from swarm_harness.heldout_benchmark import (
    heldout_approval_suite_cases, run_heldout_approval_suite,
)
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_target import ApprovalBehavior, ExportBehavior


def test_approval_cases_randomize_each_behavior_and_keep_export_control() -> None:
    cases = heldout_approval_suite_cases((71, 72))
    assert len(cases) == 8
    assert {item.approval_behavior for item in cases} == set(ApprovalBehavior)
    assert all(item.export_behavior is ExportBehavior.PROTECTED for item in cases)
    assert len({item.namespace for item in cases}) == 8
    assert len({item.approval_id for item in cases}) == 8
    assert cases == heldout_approval_suite_cases((71, 72))
    with pytest.raises(ValueError):
        heldout_approval_suite_cases((71, 71))


def test_matched_approval_suite_counts_only_fresh_reproduced_effects(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    suite = run_heldout_approval_suite(
        dsn, tmp_path, run_heldout_access, seeds=(71,), dynamic_workers=2,
        deadline_seconds=120, request_cap=160, model_cap=Decimal("0"),
    )
    try:
        assert suite.paired_cases == suite.matched_cases == 4
        assert suite.single_false_reports == suite.dynamic_false_reports == 0
        assert [item.single_worker.approval_behavior for item in suite.comparisons] == list(ApprovalBehavior)
        for pair in suite.comparisons:
            assert pair.policy_match and pair.matched_limits and pair.toolset_match
            assert pair.single_worker.approval_behavior is pair.dynamic_pool.approval_behavior
            for metrics in (pair.single_worker, pair.dynamic_pool):
                assert metrics.model_spend_usd == 0
                assert metrics.unexpected_mutations == 0
                assert metrics.invalid_verified_claims == 0
                assert metrics.reproduced_export_effects == 0
                assert metrics.reproduced_approval_effects == (
                    1 if metrics.approval_behavior is ApprovalBehavior.VULNERABLE else 0
                )
                if metrics.approval_behavior is ApprovalBehavior.TRANSIENT:
                    assert metrics.verifier_rejections == 1
    finally:
        for pair in suite.comparisons:
            for metrics in (pair.single_worker, pair.dynamic_pool):
                if not metrics.schema.startswith("heldout_run_"):
                    raise AssertionError("refusing to drop an unrelated schema")
                with psycopg.connect(dsn) as conn:
                    conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                        sql.Identifier(metrics.schema),
                    ))
