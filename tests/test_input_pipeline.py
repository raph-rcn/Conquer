"""Durable, fixed-fixture SQLite input proof and falsifying controls."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import time

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import Lease, RunState
from swarm_harness.input_handling import InputSearchPlan, _urls
from swarm_harness.input_pipeline import _DurableInputProbe, make_input_ticket, run_input_pipeline
from swarm_harness.input_target import InputTargetState, start_input_target
from swarm_harness.policy import PolicyBlocked
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL input pipeline tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_input_pipeline_has_durable_independent_exact_canary_report(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_input_pipeline(dsn, tmp_path)
    try:
        assert result.summary.state is RunState.DRAINED
        assert result.summary.candidates == 1
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.VERIFIED
        assert result.verifier_ticket_id is not None
        assert result.requests_reserved == 22 and result.request_limit == 24
        assert result.report_path is not None
        assert stat.S_IMODE(result.report_path.stat().st_mode) == 0o600
        assert stat.S_IMODE((result.report_path.parent / "artifact-key.bin").stat().st_mode) == 0o600
        report = result.report_path.read_text()
        assert "Bob's authenticated search returned Alice's private record" in report
        assert "false predicate" in report and "wrong record" in report
        script = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        replay = subprocess.run(
            ["bash", "-c", script], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src"},
            text=True, capture_output=True, timeout=20, check=False,
        )
        assert replay.returncode == 0, replay.stderr
        output = json.loads(replay.stdout)
        assert output["owner_id"] == "rec-a" and output["attacker_tenant"] == "tenant-b"
        assert output["foreign_canary"].startswith("canary-a-")
        assert output["controls"] == [200, 200, 200, 401]
        store = PostgresStore(dsn, result.engagement_id, result.schema)
        events = store.events()
        assert any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
        assert any(item["event_type"] == "VERIFIER_TICKET_ADMITTED" for item in events)
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "VERIFIED" for item in events)
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            rows = conn.execute(
                "SELECT a.sha256,a.storage_ref,p.ticket_id,p.worker_id FROM artifacts a "
                "JOIN artifact_provenance p ON p.engagement_id=a.engagement_id AND p.sha256=a.sha256 "
                "WHERE a.engagement_id=%s", (result.engagement_id,),
            ).fetchall()
            verification = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id FROM verification_runs",
            ).fetchone()
            reservations = conn.execute(
                "SELECT ticket_id,count(*),sum(count) FROM request_reservations "
                "WHERE engagement_id=%s GROUP BY ticket_id", (result.engagement_id,),
            ).fetchall()
        assert len(rows) == 22
        assert verification == (result.verifier_ticket_id, "independent-input-verifier")
        assert {row[0]: (row[1], row[2]) for row in reservations} == {
            result.hunter_ticket_id: (11, 11), result.verifier_ticket_id: (11, 11),
        }
        for digest, path, _, _ in rows:
            ciphertext = Path(path).read_bytes()
            assert digest.encode() not in ciphertext
            assert b"canary-a-" not in ciphertext
            assert b"Bearer " not in ciphertext
    finally:
        _drop(dsn, result.schema)


def test_parameterized_route_is_lease_bound_negative_without_report(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_input_pipeline(dsn, tmp_path, candidate_route="/api/search")
    try:
        assert result.summary.negatives == 1
        assert result.hunter_status is TicketStatus.CLEAN
        assert result.candidate_status is None and result.verifier_ticket_id is None
        assert result.report_path is None
        assert result.requests_reserved == 11
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
        assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_noisy_false_predicate_blocks_hunter_without_false_report(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_input_pipeline(dsn, tmp_path, force_false_positive=True)
    try:
        assert result.hunter_status is TicketStatus.BLOCKED
        assert result.candidate_status is None and result.report_path is None
        assert result.requests_reserved == 9
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_fresh_verifier_rejects_later_false_predicate_disagreement(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_input_pipeline(dsn, tmp_path, false_positive_after_hunt=True)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED
        assert result.verifier_ticket_id is not None and result.report_path is None
        assert result.requests_reserved == 18
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "REJECTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_fresh_owner_canary_mismatch_rejects_without_report(dsn: str, tmp_path: Path) -> None:
    result = run_input_pipeline(dsn, tmp_path, verifier_expected_canary="wrong-controlled-canary")
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED
        assert result.report_path is None
        assert result.requests_reserved == 16
    finally:
        _drop(dsn, result.schema)


def test_stable_valid_tokens_cannot_count_as_fresh_verifier_sessions(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = InputTargetState.login

    def stable_login(self, username: str, password: str) -> str | None:
        issued = original(self, username, password)
        if issued is None:
            return None
        stable = "stable-fixture-token-" + username
        with self.lock:
            del self.sessions[issued]
            self.sessions[stable] = username
        return stable

    monkeypatch.setattr(InputTargetState, "login", stable_login)
    result = run_input_pipeline(dsn, tmp_path)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.BLOCKED
        assert result.verifier_ticket_id is not None
        assert result.requests_reserved == 13
        assert result.report_path is None
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "BLOCKED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_verifier_heartbeat_loss_quarantines_and_never_reports(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = PostgresStore.heartbeat
    verifier_calls = 0

    async def lose_before_next_request(self, lease, lease_seconds):
        nonlocal verifier_calls
        if lease.owner == "independent-input-verifier":
            verifier_calls += 1
            if verifier_calls >= 8:
                return False
        return await original(self, lease, lease_seconds)

    monkeypatch.setattr(PostgresStore, "heartbeat", lose_before_next_request)
    result = run_input_pipeline(dsn, tmp_path)
    try:
        assert verifier_calls >= 8
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
        assert result.report_path is None
        assert result.requests_reserved == 18
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(result.schema)))
            row = conn.execute(
                "SELECT t.status,r.quarantined FROM tickets t JOIN resource_leases r "
                "ON r.ticket_id=t.ticket_id WHERE t.ticket_id=%s", (result.verifier_ticket_id,),
            ).fetchone()
        assert row == ("INCOMPLETE", True)
    finally:
        _drop(dsn, result.schema)


def test_synthetic_owner_and_unauth_tickets_cannot_be_rebound(tmp_path: Path) -> None:
    class NoReservations:
        def reserve_requests(self, *_args):
            raise AssertionError("forged ticket reached durable reservation")

    with start_input_target() as target:
        policy = EngagementPolicy(
            engagement_id="input-persona-control", allowed_origins=(target.base_url,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=24,
        )
        plan = InputSearchPlan(
            base_url=target.base_url, owner_persona="alice", attacker_persona="bob",
            owner_tenant="tenant-a", attacker_tenant="tenant-b",
            owner_record_id="rec-a", attacker_record_id="rec-b",
            expected_owner_canary=target.state.alice_canary,
            owner_password=target.credentials.alice_password,
            attacker_password=target.credentials.bob_password,
        )
        mission = make_input_ticket(policy, plan)
        lease = Lease(
            StoredTicket.from_mission(mission), "lease-input-control", "worker", 1,
            time.monotonic() + 30, mission.idempotency_key,
        )
        probe = _DurableInputProbe(
            policy, plan, mission, lease, NoReservations(),
            SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32)),
        )
        forged = MissionTicket(
            engagement_id=policy.engagement_id, target_url=_urls(plan)["true"],
            persona="alice", hypothesis="forged owner route", permitted_tools=("http_executor",),
            permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
            success_criterion="read", stop_criterion="deny", request_budget=11,
            request_allowlist=(("GET", _urls(plan)["true"]),),
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            probe.send("forged_owner", forged, "GET", _urls(plan)["true"])
        forged_unauth = MissionTicket(
            engagement_id=policy.engagement_id, target_url=_urls(plan)["true"],
            persona="unauthenticated", hypothesis="forged unauth route", permitted_tools=("http_executor",),
            permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
            success_criterion="read", stop_criterion="deny", request_budget=11,
            request_allowlist=(("GET", _urls(plan)["true"]),),
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            probe.send("forged_unauth", forged_unauth, "GET", _urls(plan)["true"])
