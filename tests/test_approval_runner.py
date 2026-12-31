"""Local approval orchestration must preserve proof, cleanup and uncertainty."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

import psycopg
from psycopg import sql
import pytest

from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_benchmark import score_heldout_run
from swarm_harness.approval_contracts import ApprovalCleanupControl
from swarm_harness.approval_cleanup import LocalApprovalCleanupBroker
from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase, start_heldout_target,
)
from swarm_harness.storage import PostgresStore


@pytest.mark.parametrize("behavior", tuple(ApprovalBehavior))
def test_approval_is_discovered_tested_cleaned_and_independently_decided(
    tmp_path: Path, behavior: ApprovalBehavior,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    with start_heldout_target(HeldoutCase.fresh(
        3801, ExportBehavior.PROTECTED, approval_behavior=behavior,
    )) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=160, model_cap=Decimal("0"),
        )
        try:
            store = PostgresStore(
                dsn, record.engagement_id, record.schema,
                artifact_reader=record.artifact_reader,
            )
            events = store.events()
            approvals = [item for item in events
                         if item["event_type"] == "TICKET_EVIDENCE_DERIVED"
                         and item["payload"].get("controller_decision", {}).get("kind")
                         == "WORKFLOW_GATE"]
            assert len(approvals) == 1
            assert approvals[0]["payload"]["source_evidence"]
            with store._connection() as conn:
                journals = conn.execute(
                    """SELECT outcome,lease_id FROM approval_mutation_intents
                       WHERE engagement_id=%s ORDER BY created_at""",
                    (record.engagement_id,),
                ).fetchall()
                approval_candidates = conn.execute(
                    """SELECT c.candidate_id,c.status FROM candidates c
                       JOIN tickets t ON t.ticket_id=c.ticket_id
                       WHERE c.engagement_id=%s AND
                       t.payload->'expected_evidence' ? 'approval_state_freshness_v1'""",
                    (record.engagement_id,),
                ).fetchall()
                approval_verifications = conn.execute(
                    """SELECT v.outcome FROM verification_runs v
                       JOIN candidates c ON c.candidate_id=v.candidate_id
                       JOIN tickets t ON t.ticket_id=c.ticket_id
                       WHERE c.engagement_id=%s AND
                       t.payload->'expected_evidence' ? 'approval_state_freshness_v1'""",
                    (record.engagement_id,),
                ).fetchall()
                control_refs = conn.execute(
                    """SELECT sha256 FROM artifact_provenance
                       WHERE engagement_id=%s""", (record.engagement_id,),
                ).fetchall()
            assert journals
            assert all(item["outcome"] != "IN_FLIGHT" for item in journals)
            assert target.state.persistent_mutations == 0
            token = target.access.approval_cleanup.token.encode()
            assert all(token not in record.artifact_reader(item["sha256"])
                       for item in control_refs)

            if behavior is ApprovalBehavior.VULNERABLE:
                assert [item["outcome"] for item in journals] == ["CLEANED", "CLEANED"]
                assert [item["status"] for item in approval_candidates] == ["VERIFIED"]
                assert [item["outcome"] for item in approval_verifications] == ["VERIFIED"]
                assert len(record.report_candidate_ids) == 1
                assert any(item["event_type"] == "APPROVAL_SESSION_FRESHNESS_CONFIRMED"
                           for item in events)
            elif behavior is ApprovalBehavior.TRANSIENT:
                assert [item["outcome"] for item in journals] == ["CLEANED", "NO_CHANGE"]
                assert [item["status"] for item in approval_candidates] == ["REJECTED"]
                assert [item["outcome"] for item in approval_verifications] == ["REJECTED"]
                assert not record.report_candidate_ids
            elif behavior is ApprovalBehavior.PROTECTED:
                assert [item["outcome"] for item in journals] == ["NO_CHANGE"]
                assert not approval_candidates and not approval_verifications
                assert record.coordinator_state == "DRAINED"
            else:
                assert [item["outcome"] for item in journals] == ["NO_CHANGE"]
                assert not approval_candidates and not approval_verifications
                assert record.coordinator_state == "INCOMPLETE"
        finally:
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))


def test_approval_cleanup_failure_quarantines_the_mutation(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    with start_heldout_target(HeldoutCase.fresh(
        3802, ExportBehavior.PROTECTED,
        approval_behavior=ApprovalBehavior.VULNERABLE,
    )) as target:
        control = target.access.approval_cleanup
        access = replace(target.access, approval_cleanup=ApprovalCleanupControl(
            control.url, "incorrect-local-control-" + "0" * 32,
        ))
        record = run_heldout_access(
            access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=160, model_cap=Decimal("0"),
        )
        try:
            store = PostgresStore(
                dsn, record.engagement_id, record.schema,
                artifact_reader=record.artifact_reader,
            )
            with store._connection() as conn:
                rows = conn.execute(
                    """SELECT j.outcome,l.quarantined,l.lock_key FROM approval_mutation_intents j
                       JOIN resource_leases l ON l.ticket_id=j.ticket_id
                       AND l.lease_id=j.lease_id
                       WHERE j.engagement_id=%s""", (record.engagement_id,),
                ).fetchall()
                candidates = conn.execute(
                    "SELECT count(*) AS total FROM candidates WHERE engagement_id=%s",
                    (record.engagement_id,),
                ).fetchone()
            assert rows
            assert all(item["outcome"] == "IN_FLIGHT" and item["quarantined"]
                       for item in rows)
            assert any(item["lock_key"].startswith("approval:") for item in rows)
            assert candidates["total"] == 0
            assert target.state.persistent_mutations == 1
            assert record.coordinator_state == "INCOMPLETE"
            assert not record.report_candidate_ids
        finally:
            # Test-owned cleanup runs outside the failed harness path and
            # cannot retroactively turn its quarantined ticket into proof.
            body = json.dumps({
                "id": target.state.case.approval_id,
                "expected_version": target.state.approval_version,
            }).encode()
            request = Request(
                control.url, data=body, method="POST",
                headers={"X-Local-Test-Control": control.token,
                         "Content-Type": "application/json"},
            )
            with urlopen(request, timeout=5) as response:
                assert response.status == 200
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))


def test_pre_request_discovery_crash_recovers_before_approval_proof(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    with start_heldout_target(HeldoutCase.fresh(
        3804, ExportBehavior.PROTECTED,
        approval_behavior=ApprovalBehavior.VULNERABLE,
    )) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=160, model_cap=Decimal("0"), fault="worker_crash",
        )
        try:
            metrics = score_heldout_run(
                dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
            )
            assert metrics.fault_events >= 1
            assert metrics.recovery_after_fault == "same ticket completed after fault"
            assert metrics.reproduced_approval_effects == 1
            assert metrics.false_reports == 0
            assert metrics.unexpected_mutations == 0
            assert target.state.persistent_mutations == 0
        finally:
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))


def test_verifier_cleanup_failure_keeps_approval_lock_and_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    original = LocalApprovalCleanupBroker.__call__
    reset_attempts = 0

    def fail_second_reset(self, lease, intent_id, expected_version):
        nonlocal reset_attempts
        reset_attempts += 1
        if reset_attempts == 2:
            raise OSError("synthetic verifier cleanup outage after decision")
        return original(self, lease, intent_id, expected_version)

    monkeypatch.setattr(LocalApprovalCleanupBroker, "__call__", fail_second_reset)
    with start_heldout_target(HeldoutCase.fresh(
        3803, ExportBehavior.PROTECTED,
        approval_behavior=ApprovalBehavior.VULNERABLE,
    )) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=160, model_cap=Decimal("0"),
        )
        try:
            store = PostgresStore(
                dsn, record.engagement_id, record.schema,
                artifact_reader=record.artifact_reader,
            )
            with store._connection() as conn:
                rows = conn.execute(
                    """SELECT j.outcome,t.status,l.lock_key,l.quarantined
                       FROM approval_mutation_intents j
                       JOIN tickets t ON t.ticket_id=j.ticket_id
                       LEFT JOIN resource_leases l ON l.ticket_id=j.ticket_id
                       AND l.lease_id=j.lease_id
                       WHERE j.engagement_id=%s""", (record.engagement_id,),
                ).fetchall()
                candidates = conn.execute(
                    "SELECT status FROM candidates WHERE engagement_id=%s",
                    (record.engagement_id,),
                ).fetchall()
            assert reset_attempts == 2
            assert any(item["outcome"] == "CLEANED" for item in rows)
            uncertain = [item for item in rows if item["outcome"] == "IN_FLIGHT"]
            assert uncertain and all(item["status"] == "INCOMPLETE" and item["quarantined"]
                                     for item in uncertain)
            assert any(item["lock_key"].startswith("approval:") for item in uncertain)
            assert [item["status"] for item in candidates] == ["BLOCKED"]
            assert target.state.persistent_mutations == 1
            assert record.coordinator_state == "INCOMPLETE"
            assert not record.report_candidate_ids
        finally:
            control = target.access.approval_cleanup
            body = json.dumps({
                "id": target.state.case.approval_id,
                "expected_version": target.state.approval_version,
            }).encode()
            with urlopen(Request(
                control.url, data=body, method="POST",
                headers={"X-Local-Test-Control": control.token,
                         "Content-Type": "application/json"},
            ), timeout=5) as response:
                assert response.status == 200
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))
