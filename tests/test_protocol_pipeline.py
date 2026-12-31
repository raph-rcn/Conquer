"""Durable, fixed-fixture SSE authorization proof and negative controls."""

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
from swarm_harness.policy import PolicyBlocked
from swarm_harness.protocol_pipeline import _DurableProtocolProbe, make_protocol_ticket, run_protocol_pipeline
from swarm_harness.protocol_target import ProtocolTargetState, start_protocol_test_server
from swarm_harness.protocol_testing import ProtocolPlan, _ticket_set
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL SSE pipeline tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_sse_pipeline_has_durable_nonce_bound_foreign_frame_report(
    dsn: str, tmp_path: Path,
) -> None:
    result = run_protocol_pipeline(dsn, tmp_path)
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
        assert "complete SSE frame" in report
        assert "tenant-a-event-" in report
        assert "wrong channel" in report and "protected owner channel" in report
        script = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        replay = subprocess.run(
            ["bash", "-c", script], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src"},
            text=True, capture_output=True, timeout=20, check=False,
        )
        assert replay.returncode == 0, replay.stderr
        output = json.loads(replay.stdout)
        assert output["attacker_tenant"] == "tenant-b"
        assert output["foreign_channel"] == "tenant-a"
        assert output["foreign_canary"].startswith("tenant-a-event-")
        assert output["controls"] == [404, 401, 403]
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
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
            reservations = conn.execute(
                "SELECT ticket_id,count(*),sum(count) FROM request_reservations "
                "WHERE engagement_id=%s GROUP BY ticket_id", (result.engagement_id,),
            ).fetchall()
            verification = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id FROM verification_runs",
            ).fetchone()
        assert len(rows) == 22
        assert verification == (result.verifier_ticket_id, "independent-sse-verifier")
        assert {row[0]: (row[1], row[2]) for row in reservations} == {
            result.hunter_ticket_id: (11, 11), result.verifier_ticket_id: (11, 11),
        }
        for _, path, _, _ in rows:
            ciphertext = Path(path).read_bytes()
            assert b"tenant-a-event-" not in ciphertext
            assert b"Bearer " not in ciphertext
            assert b"channel-message" not in ciphertext
    finally:
        _drop(dsn, result.schema)


def test_protected_sse_fixture_records_negative_without_report(dsn: str, tmp_path: Path) -> None:
    result = run_protocol_pipeline(dsn, tmp_path, cross_tenant_sse_enabled=False)
    try:
        assert result.summary.negatives == 1
        assert result.hunter_status is TicketStatus.CLEAN
        assert result.candidate_status is None and result.verifier_ticket_id is None
        assert result.report_path is None and result.requests_reserved == 11
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "NEGATIVE_PROOF_RECORDED" for item in events)
        assert not any(item["event_type"] == "CANDIDATE_SUBMITTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_fresh_verifier_rejects_later_denied_channel_without_report(dsn: str, tmp_path: Path) -> None:
    result = run_protocol_pipeline(dsn, tmp_path, disable_after_hunt=True)
    try:
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.REJECTED
        assert result.verifier_ticket_id is not None and result.report_path is None
        assert result.requests_reserved == 22
        events = PostgresStore(dsn, result.engagement_id, result.schema).events()
        assert any(item["event_type"] == "VERIFICATION_RECORDED"
                   and item["payload"]["outcome"] == "REJECTED" for item in events)
    finally:
        _drop(dsn, result.schema)


def test_fresh_owner_canary_disagreement_rejects_without_report(dsn: str, tmp_path: Path) -> None:
    result = run_protocol_pipeline(dsn, tmp_path, verifier_expected_canary="wrong-controlled-canary")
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
    original = ProtocolTargetState.login

    def stable_login(self, username: str, password: str) -> str | None:
        issued = original(self, username, password)
        if issued is None:
            return None
        stable = "stable-fixture-token-" + username
        with self.lock:
            del self.sessions[issued]
            self.sessions[stable] = username
        return stable

    monkeypatch.setattr(ProtocolTargetState, "login", stable_login)
    result = run_protocol_pipeline(dsn, tmp_path)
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
        if lease.owner == "independent-sse-verifier":
            verifier_calls += 1
            if verifier_calls >= 8:
                return False
        return await original(self, lease, lease_seconds)

    monkeypatch.setattr(PostgresStore, "heartbeat", lose_before_next_request)
    result = run_protocol_pipeline(dsn, tmp_path)
    try:
        assert verifier_calls >= 8
        assert result.hunter_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.NEEDS_VERIFICATION
        assert result.report_path is None and result.requests_reserved == 18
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

    with start_protocol_test_server() as target:
        policy = EngagementPolicy(
            engagement_id="sse-persona-control", allowed_origins=(target.base_url,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=24, allow_mutations=True,
        )
        plan = ProtocolPlan(
            base_url=target.base_url, owner_persona="alice", attacker_persona="bob",
            owner_tenant="tenant-a", attacker_tenant="tenant-b",
            owner_channel="tenant-a", attacker_channel="tenant-b",
            expected_owner_canary=target.state.alice_canary,
            owner_password=target.credentials.alice_password,
            attacker_password=target.credentials.bob_password,
        )
        owner, _, unauth, urls = _ticket_set(policy, plan, "sse-persona")
        mission = make_protocol_ticket(policy, plan, urls)
        lease = Lease(
            StoredTicket.from_mission(mission), "lease-sse-control", "worker", 1,
            time.monotonic() + 30, mission.idempotency_key,
        )
        probe = _DurableProtocolProbe(
            policy, plan, mission, owner, unauth, urls, lease, NoReservations(),
            SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32)),
        )
        forged = MissionTicket(
            engagement_id=policy.engagement_id, target_url=urls["candidate_event"][0],
            persona="alice", hypothesis="forged owner event", permitted_tools=("http_executor",),
            permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
            success_criterion="read", stop_criterion="deny", request_budget=11,
            request_allowlist=(("GET", urls["candidate_event"][0]),),
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            probe.send("forged_owner", forged, "GET", urls["candidate_event"][0])
        forged_unauth = MissionTicket(
            engagement_id=policy.engagement_id, target_url=urls["unauth_event"][0],
            persona="unauthenticated", hypothesis="forged unauth event", permitted_tools=("http_executor",),
            permitted_actions=("read",), expected_evidence=("raw_http_exchange",),
            success_criterion="read", stop_criterion="deny", request_budget=11,
            request_allowlist=(("GET", urls["unauth_event"][0]),),
        )
        with pytest.raises(PolicyBlocked, match="persona, action, or route"):
            probe.send("forged_unauth", forged_unauth, "GET", urls["unauth_event"][0])
