"""Durable local approval proof cannot skip sessions, cleanup, or quarantine."""

from __future__ import annotations

from decimal import Decimal
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import pytest

from swarm_harness.approval_cleanup import LocalApprovalCleanupBroker
from swarm_harness.approval_verifier import ObservedApprovalVerifier
from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.brokered_http import CookieLoginRecipe
from swarm_harness.contracts import CandidateStatus, TicketStatus
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase,
    start_cookie_heldout_target, start_heldout_target,
)
from swarm_harness.storage import PostgresStore, SessionFreshnessError


def _database() -> str:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for local PostgreSQL integration")
    return dsn


def _cookie_plan(access) -> AuthPlan:
    accounts = {item.username: item for item in access.accounts}
    return AuthPlan(
        login_url=access.base_url + "/cookie/session",
        identity_url=access.base_url + "/api/me",
        tenant_by_persona={name: accounts[name].tenant for name in ("owner", "peer")},
        password_for_persona=lambda name: accounts[name].password,
        mode="cookie_json",
        cookie_recipe=CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token"),
    )


def _drop(dsn: str, schema: str) -> None:
    assert schema.startswith("heldout_run_")
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
def test_approval_report_gate_rechecks_roles_contract_and_cleanup(
    tmp_path: Path, mode: str,
) -> None:
    dsn = _database()
    case = HeldoutCase.fresh(
        7502, ExportBehavior.PROTECTED, approval_behavior=ApprovalBehavior.VULNERABLE,
    )
    factory = start_cookie_heldout_target if mode == "cookie" else start_heldout_target
    with factory(case) as target:
        expected_hash = target.access.approval_access.sha256
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=160, model_cap=Decimal("0"),
            **({"auth_plan_factory": _cookie_plan} if mode == "cookie" else {}),
        )
    try:
        store = PostgresStore(
            dsn, record.engagement_id, record.schema,
            artifact_reader=record.artifact_reader,
        )
        assert len(record.report_candidate_ids) == 1
        assert store.approval_cleanup_debt() == 0
        candidate_id = record.report_candidate_ids[0]
        with store._connection() as conn:
            run = conn.execute(
                """SELECT * FROM verification_runs WHERE candidate_id=%s""",
                (candidate_id,),
            ).fetchone()
            assert run is not None and run["outcome"] == CandidateStatus.VERIFIED
            gate = conn.execute(
                """SELECT event_id,payload FROM events WHERE engagement_id=%s
                   AND ticket_id=%s AND event_type='APPROVAL_SESSION_FRESHNESS_CONFIRMED'""",
                (record.engagement_id, run["verifier_ticket_id"]),
            ).fetchone()
            assert gate is not None
        payload = gate["payload"]
        assert payload["candidate_id"] == candidate_id
        assert payload["verifier_lease_id"] == run["verifier_lease_id"]
        assert payload["cleanup_intent_id"]
        assert payload["authorization_expectation_sha256"] == expected_hash
        assert set(payload["verifier_refs"]) == {
            "owner_login", "owner_identity", "peer_login", "peer_identity",
        }
        args = dict(
            baseline_artifacts=tuple(run["baseline_artifacts"]),
            proof_artifacts=tuple(run["proof_artifacts"]),
            control_artifacts=tuple(run["control_artifacts"]),
        )
        store.require_verified_run(candidate_id, run["run_id"],
                                   run["verifier_ticket_id"], **args)
        with store._connection() as conn:
            changed = dict(payload)
            changed["authorization_expectation_sha256"] = "0" * 64
            conn.execute("UPDATE events SET payload=%s WHERE event_id=%s",
                         (Jsonb(changed), gate["event_id"]))
        with pytest.raises(SessionFreshnessError):
            store.require_verified_run(candidate_id, run["run_id"],
                                       run["verifier_ticket_id"], **args)
        with store._connection() as conn:
            conn.execute("UPDATE events SET payload=%s WHERE event_id=%s",
                         (Jsonb(payload), gate["event_id"]))
            conn.execute(
                """DELETE FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='APPROVAL_CONTROLLER_CLEANUP_ATTESTED'
                   AND payload->>'intent_id'=%s""",
                (record.engagement_id, run["verifier_ticket_id"],
                 payload["cleanup_intent_id"]),
            )
        with pytest.raises(SessionFreshnessError):
            store.require_verified_run(candidate_id, run["run_id"],
                                       run["verifier_ticket_id"], **args)
    finally:
        _drop(dsn, record.schema)


def test_approval_verified_cannot_skip_precommit_freshness_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = _database()
    monkeypatch.setattr(PostgresStore, "require_fresh_approval_sessions",
                        lambda _self, *_args, **_kwargs: None)
    with start_heldout_target(HeldoutCase.fresh(
        7503, ExportBehavior.PROTECTED,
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
        assert not record.report_candidate_ids
        assert not any(event["event_type"] == "APPROVAL_SESSION_FRESHNESS_CONFIRMED"
                       for event in store.events())
        with store._connection() as conn:
            verified = conn.execute(
                """SELECT count(*) AS total FROM verification_runs
                   WHERE outcome='VERIFIED'""",
            ).fetchone()
        assert verified["total"] == 0
    finally:
        _drop(dsn, record.schema)


def test_approval_verifier_without_journal_cannot_release_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = _database()
    def premature_block(self, lease, candidate):
        self.store.record_verification(
            candidate.candidate_id, lease.owner, CandidateStatus.BLOCKED,
            baseline_artifacts=(), proof_artifacts=(), control_artifacts=(),
            detail="injected verifier stopped before state journal",
            verifier_lease=lease,
        )
    monkeypatch.setattr(ObservedApprovalVerifier, "execute", premature_block)
    with start_heldout_target(HeldoutCase.fresh(
        7505, ExportBehavior.PROTECTED,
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
        assert store.approval_cleanup_debt() == 0
        assert not record.report_candidate_ids
        with store._connection() as conn:
            verifier = conn.execute(
                """SELECT t.ticket_id,t.status FROM tickets t
                   WHERE t.engagement_id=%s AND
                   t.payload->'expected_evidence' ? 'approval_state_freshness_v1'
                   AND EXISTS (SELECT 1 FROM verification_assignments a
                               WHERE a.verifier_ticket_id=t.ticket_id)""",
                (record.engagement_id,),
            ).fetchone()
            assert verifier is not None
            locks = conn.execute(
                """SELECT quarantined FROM resource_leases WHERE ticket_id=%s""",
                (verifier["ticket_id"],),
            ).fetchall()
        assert verifier["status"] == TicketStatus.INCOMPLETE
        assert locks and all(row["quarantined"] for row in locks)
    finally:
        _drop(dsn, record.schema)


@pytest.mark.parametrize("false_rejection", [False, True])
def test_unresolved_verifier_mutation_keeps_locks_and_debt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, false_rejection: bool,
) -> None:
    dsn = _database()
    original_cleanup = LocalApprovalCleanupBroker.__call__
    def failing_cleanup(self, lease, intent_id, expected_version):
        if lease.owner == "independent-observed-approval-verifier":
            raise ValueError("injected verifier cleanup failure")
        return original_cleanup(self, lease, intent_id, expected_version)
    monkeypatch.setattr(LocalApprovalCleanupBroker, "__call__", failing_cleanup)
    if false_rejection:
        original_record = PostgresStore.record_verification
        def incorrect_rejection(self, candidate_id, verifier_worker_id, outcome, **kwargs):
            if (verifier_worker_id == "independent-observed-approval-verifier"
                    and outcome is CandidateStatus.BLOCKED):
                outcome = CandidateStatus.REJECTED
            return original_record(self, candidate_id, verifier_worker_id, outcome, **kwargs)
        monkeypatch.setattr(PostgresStore, "record_verification", incorrect_rejection)
    with start_heldout_target(HeldoutCase.fresh(
        7504, ExportBehavior.PROTECTED,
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
            assert store.approval_cleanup_debt() == 1
            assert not record.report_candidate_ids
            with store._connection() as conn:
                journal = conn.execute(
                    """SELECT ticket_id,lease_id FROM approval_mutation_intents
                       WHERE engagement_id=%s AND outcome='IN_FLIGHT'""",
                    (record.engagement_id,),
                ).fetchone()
                assert journal is not None
                ticket = conn.execute(
                    "SELECT status FROM tickets WHERE ticket_id=%s",
                    (journal["ticket_id"],),
                ).fetchone()
                locks = conn.execute(
                    """SELECT quarantined FROM resource_leases
                       WHERE ticket_id=%s AND lease_id=%s""",
                    (journal["ticket_id"], journal["lease_id"]),
                ).fetchall()
            assert ticket["status"] == TicketStatus.INCOMPLETE
            assert locks and all(row["quarantined"] for row in locks)
            assert target.state.persistent_mutations == 1
        finally:
            # Fixture cleanup is external to this failed run and cannot
            # retroactively convert its journal into a verified finding.
            control = target.access.approval_cleanup
            request = Request(
                control.url,
                data=json.dumps({
                    "id": target.state.case.approval_id,
                    "expected_version": target.state.approval_version,
                }).encode(), method="POST",
                headers={"X-Local-Test-Control": control.token,
                         "Content-Type": "application/json"},
            )
            with urlopen(request, timeout=5) as response:
                assert response.status == 200
            _drop(dsn, record.schema)
