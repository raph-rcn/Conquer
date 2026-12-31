"""Durable local credit proof, independent verifier, and uncertain cleanup gates."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import json
import time

import psycopg
from psycopg import sql
import pytest

from swarm_harness.business_logic import CreditReplayPlan
from swarm_harness.business_pipeline import _CreditSession, make_business_ticket, run_business_pipeline
from swarm_harness.contracts import CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import Lease, RunState
from swarm_harness.local_target import LocalTargetState, start_test_server
from swarm_harness.policy import PolicyBlocked
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL business pipeline tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_credit_replay_has_durable_independent_proof_report_and_cleanup(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_business_pipeline(dsn, tmp_path)
    try:
        assert result.summary.state is RunState.DRAINED
        assert result.summary.candidates == 1
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.VERIFIED
        assert result.verifier_ticket_id is not None
        assert result.report_path is not None
        assert result.requests_reserved == 24 and result.request_limit == 30
        assert result.final_balance == 0 and not result.final_promo_claimed
        assert stat.S_IMODE(result.report_path.stat().st_mode) == 0o600
        assert stat.S_IMODE((result.report_path.parent / "artifact-key.bin").stat().st_mode) == 0o600
        report = result.report_path.read_text()
        assert "0 → 25 → 50" in report
        assert "cleanup read-back: 0" in report
        assert "/api/credits/claim/vulnerable" in report
        script = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        replay = subprocess.run(
            ["bash", "-c", script], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src"},
            text=True, capture_output=True, timeout=20, check=False,
        )
        assert replay.returncode == 0, replay.stderr
        assert json.loads(replay.stdout)["after_replay"] == 50
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
        assert any(item["event_type"] == "VERIFIER_TICKET_ADMITTED" for item in events)
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "VERIFIED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_protected_route_produces_lease_bound_negative_and_no_report(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_business_pipeline(dsn, tmp_path, candidate_route="/api/credits/claim")
    try:
        assert result.summary.negatives == 1
        assert result.hunter_status is TicketStatus.CLEAN
        assert result.candidate_status is None
        assert result.report_path is None
        assert result.requests_reserved == 11
        assert result.final_balance == 0 and not result.final_promo_claimed
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
        assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_wrong_verifier_value_rejects_candidate_without_report_and_cleans(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_business_pipeline(dsn, tmp_path, verifier_credit_amount=30)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED
        assert result.report_path is None
        assert result.final_balance == 0 and not result.final_promo_claimed
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "REJECTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_reused_valid_login_session_blocks_clean_context_verification(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = LocalTargetState.login
    successful_logins = 0

    def stable_token(self: LocalTargetState, username: str, password: str) -> str | None:
        nonlocal successful_logins
        issued = original(self, username, password)
        if issued is None:
            return None
        successful_logins += 1
        stable = "fixture-stable-" + username
        with self.lock:
            self.sessions.pop(issued, None)
            self.sessions[stable] = username
        return stable

    monkeypatch.setattr(LocalTargetState, "login", stable_token)
    result = run_business_pipeline(dsn, tmp_path)
    try:
        assert successful_logins >= 2
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.BLOCKED
        assert result.verifier_ticket_id is not None
        assert result.report_path is None
        assert result.final_balance == 0 and not result.final_promo_claimed
        store = PostgresStore(dsn, result.engagement_id, result.schema)
        events = store.events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "BLOCKED" for item in events)
        with store._connection() as conn:
            candidate = conn.execute(
                "SELECT baseline_artifacts FROM candidates WHERE engagement_id=%s",
                (result.engagement_id,),
            ).fetchone()
            detail = conn.execute(
                "SELECT detail FROM verification_runs WHERE verifier_ticket_id=%s",
                (result.verifier_ticket_id,),
            ).fetchone()["detail"]
        assert len(candidate["baseline_artifacts"]) == 3  # Includes durable hunter login.
        assert "reused the hunter session" in detail
    finally:
        _drop(dsn, result.schema)


def test_failed_cleanup_quarantines_account_lock_and_never_promotes_candidate(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_business_pipeline(dsn, tmp_path, invalid_cleanup_token=True)
    try:
        assert result.summary.incomplete == 1
        assert result.hunter_status is TicketStatus.INCOMPLETE
        assert result.candidate_status is None and result.report_path is None
        assert result.final_balance == 50 and result.final_promo_claimed
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            row = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE engagement_id=%s AND lock_key='credit:alice'",
                (result.engagement_id,),
            ).fetchone()
        assert row == (True,)
    finally:
        _drop(dsn, result.schema)


def test_synthetic_personas_cannot_rebind_cleanup_or_unauthenticated_controls(tmp_path: Path) -> None:
    class NoReservations:
        def reserve_requests(self, *_args):
            raise AssertionError("forged ticket reached durable reservation")

    with start_test_server() as target:
        policy = EngagementPolicy(
            engagement_id="business-persona-control", allowed_origins=(target.base_url,),
            allowed_personas=("alice", "unauthenticated", "fixture-controller"),
            allowed_actions=("authenticate", "read", "claim", "cleanup"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=30, allow_mutations=True,
        )
        plan = CreditReplayPlan(
            target.base_url, "alice", "tenant-a",
            target.credentials.alice_password, target.state.cleanup_token,
        )
        mission = make_business_ticket(policy, plan)
        lease = Lease(
            StoredTicket.from_mission(mission, replay_safe=False), "lease-control", "worker", 1,
            time.monotonic() + 30, mission.idempotency_key,
        )
        session = _CreditSession(
            policy, plan, mission, lease, NoReservations(),
            SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32)),
        )
        forged_cleanup = MissionTicket(
            engagement_id=policy.engagement_id, target_url=plan.url("/__test__/reset-credits"),
            persona="alice", hypothesis="forged cleanup persona", permitted_tools=("http_executor",),
            permitted_actions=("cleanup",), expected_evidence=("raw_http",),
            success_criterion="reset", stop_criterion="denial", request_budget=13,
            request_allowlist=(("POST", plan.url("/__test__/reset-credits")),),
            persistent_action=True, resource_locks=mission.resource_locks,
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            session.send(
                "forged_cleanup", "POST", "/__test__/reset-credits", "cleanup",
                ticket=forged_cleanup, payload={"username": "alice"},
                extra_headers={"X-Local-Test-Control": target.state.cleanup_token},
            )
        forged_unauth = MissionTicket(
            engagement_id=policy.engagement_id, target_url=plan.url(plan.candidate_route),
            persona="fixture-controller", hypothesis="forged unauthenticated control",
            permitted_tools=("http_executor",), permitted_actions=("claim",),
            expected_evidence=("raw_http",), success_criterion="claim",
            stop_criterion="denial", request_budget=13,
            request_allowlist=(("POST", plan.url(plan.candidate_route)),),
            persistent_action=True,
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            session.send(
                "forged_unauth", "POST", plan.candidate_route, "claim",
                ticket=forged_unauth,
                payload={"code": plan.promo_code, "request_key": "forged-key"},
            )
        assert target.state.balances["alice"] == 0


def test_verifier_heartbeat_loss_quarantines_effect_and_prevents_report(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = PostgresStore.heartbeat
    verifier_calls = 0

    async def lose_after_first_grant(self, lease, lease_seconds):
        nonlocal verifier_calls
        if lease.owner == "independent-credit-verifier":
            verifier_calls += 1
            if verifier_calls >= 7:
                return False
        return await original(self, lease, lease_seconds)

    monkeypatch.setattr(PostgresStore, "heartbeat", lose_after_first_grant)
    result = run_business_pipeline(dsn, tmp_path)
    try:
        assert verifier_calls >= 7
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
        assert result.report_path is None
        assert result.final_balance == 25 and result.final_promo_claimed
        assert result.verifier_ticket_id is not None
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            verifier_status = conn.execute(
                "SELECT status FROM tickets WHERE ticket_id=%s", (result.verifier_ticket_id,),
            ).fetchone()
            lock = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE engagement_id=%s AND lock_key='credit:alice'",
                (result.engagement_id,),
            ).fetchone()
        assert verifier_status == ("INCOMPLETE",)
        assert lock == (True,)
    finally:
        _drop(dsn, result.schema)


def test_verification_commit_failure_is_incomplete_and_never_reported(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def lose_commit_acknowledgement(self, *_args, **_kwargs):
        raise OSError("injected verifier commit failure")

    monkeypatch.setattr(PostgresStore, "record_verification", lose_commit_acknowledgement)
    result = run_business_pipeline(dsn, tmp_path)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
        assert result.report_path is None
        assert result.final_balance == 0 and not result.final_promo_claimed
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            verifier_status = conn.execute(
                "SELECT status FROM tickets WHERE ticket_id=%s", (result.verifier_ticket_id,),
            ).fetchone()
            lock = conn.execute(
                "SELECT quarantined FROM resource_leases WHERE engagement_id=%s AND lock_key='credit:alice'",
                (result.engagement_id,),
            ).fetchone()
        assert verifier_status == ("INCOMPLETE",)
        assert lock == (True,)
    finally:
        _drop(dsn, result.schema)
